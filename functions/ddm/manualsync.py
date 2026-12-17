"""Private operator-invoked inventory and DNS reconciliation, outside IP observation slots."""
from __future__ import annotations

import json
import re
import time

from . import inventory, subdomain_catalog
from .cycle import dnsname, ipv4, notices, probe, queue_rows, sync_dns
from .net import Error, key
from .state import journal, now_text, singleton, status

REQUEST_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
_KIND = "manual-sync"
# Native cycle uses a 300s slot; the HTTP runtime is bounded to 65s. Reserve
# 10s for storage/response jitter so manual work does not crowd the native tick.
SLOT = 300
MANUAL_GUARD = 75
TICK_START_GRACE = 8


def near_tick(now=None):
    elapsed = int(time.time() if now is None else now) % SLOT
    until = SLOT - elapsed
    if elapsed < TICK_START_GRACE:
        return TICK_START_GRACE - elapsed
    return until + TICK_START_GRACE if until <= MANUAL_GUARD else 0


def _prior(db, identity, request_id):
    existing = db.get("ddm_effects", identity)
    if existing is None:
        return None
    if existing.get("kind") != _KIND or existing.get("record_key") != request_id:
        raise Error("manual sync identity mismatch")
    state = existing.get("status")
    if state == "done":
        answer = json.loads(existing["payload"])
        if (
            not isinstance(answer, dict)
            or set(answer) not in (
                {"catalog_changes", "dns_confirmed", "dns_attention"},
                {"catalog_changes", "dns_confirmed", "dns_attention", "subdomain_changes"},
            )
            or any(type(v) is not int or v < 0 for v in answer.values())
        ):
            raise Error("invalid durable manual sync result")
        return {"status": "completed", "replayed": True, **answer}, 200
    if state in {"sending", "held"}:
        # A previous invocation may have patched Timeweb, even if its own
        # response was lost. Native reconciliation handles individual effects
        # read-only first; don't automatically retry the same operator request.
        return {"status": "needs-review", "retryable": False}, 409
    if state != "queued" or existing.get("payload") != "{}" or existing.get("attempts") != 0:
        raise Error("invalid manual sync receipt")
    return None


def sync(db, http, *, request_id, timeweb_token, selection, sources, include_subdomains=False):
    if not REQUEST_ID.fullmatch(request_id) or not timeweb_token:
        raise Error("manual sync requires exact operator request and provider configuration")
    identity = key(_KIND, request_id)
    # Safe replay is available even near a native tick; it needs no lock or Timeweb.
    previous = _prior(db, identity, request_id)
    if previous is not None:
        return previous
    retry = near_tick()
    if retry:
        return {"status": "scheduled-cycle-near", "retryable": True, "retry_after": retry}, 409
    with singleton(db, "dns-cycle"):
        previous = _prior(db, identity, request_id)
        if previous is not None:
            return previous
        retry = near_tick()
        if retry:
            return {"status": "scheduled-cycle-near", "retryable": True, "retry_after": retry}, 409
        try:
            state = db.get("system_state", "primary") or {}
            expected = state.get("current_ip")
            watermark = state.get("last_ip_check_at")
            # This full read + plan performs no mutation. Catalogue changes
            # happen only after a fresh IP observation agrees with native state.
            proved = inventory.read_consistent(
                http, timeweb_token, dnsname, ipv4, include_subdomains=include_subdomains,
            )
            prepared = inventory.prepare(db, proved)
            observed, _ = probe(http, sources)
            if not expected or not watermark or observed != expected:
                return {"status": "native-ip-not-confirmed", "retryable": True, "retry_after": 15}, 409
            if http.remaining() < 25:
                return {"status": "insufficient-time-before-effects", "retryable": True}, 503
        except subdomain_catalog.CatalogUnverified:
            return {"status": "subdomain-catalog-unverified", "retryable": True}, 503
        except (Error, OSError, ValueError, TypeError, KeyError):
            return {"status": "provider-read-unavailable", "retryable": True}, 503

        try:
            job = journal(db, identity, _KIND, request_id, "{}")
            if job.get("status") != "queued":
                raise Error("manual sync claim changed")
            # No catalogue/DNS mutation before this acknowledged durable marker.
            status(db, identity, "sending", attempts=1)
        except (Error, OSError, ValueError, TypeError, KeyError):
            # There are no external effects from this invocation yet. The same
            # request ID can safely be retried if the marker remains queued;
            # an ambiguously persisted sending marker will need review.
            return {"status": "claim-unavailable", "retryable": True}, 503
        try:
            catalog = inventory.apply(db, prepared, advance_watermark=False)
            report = sync_dns(db, http, observed, timeweb_token, identity, selection, require_complete=True)
            confirmed = {"обновлено", "сверено"}
            diagnostics = sorted(set((fqdn, result) for fqdn, result in report if result not in confirmed))
            if diagnostics:
                # The native worker delivers the existing outbox. The manual
                # endpoint never sends Telegram or changes recipient policy.
                diagnostic_text = "Timeweb DNS: " + "; ".join(f"{fqdn}: {result}" for fqdn, result in diagnostics)
                queue_rows(db, notices(
                    db, selection, "dns-alert", [observed, diagnostics],
                    "Dynamic IP: Timeweb DNS требует внимания", diagnostic_text[:4000],
                ))
            answer = {"catalog_changes": catalog["changes"],
                      "dns_confirmed": sum(result in confirmed for _, result in report),
                      "dns_attention": len(diagnostics)}
            if include_subdomains:
                answer["subdomain_changes"] = catalog["subdomain_changes"]
            db.change("ddm_effects", identity, {
                "payload": json.dumps(answer, sort_keys=True, separators=(",", ":")),
                "status": "done", "updated_at": now_text(),
            })
        except (Error, OSError, ValueError, TypeError, KeyError):
            # Completion response itself can be lost. Do not overwrite a
            # confirmed durable answer with held; read it back if possible.
            try:
                final = _prior(db, identity, request_id)
                if final and final[1] == 200:
                    return final
                status(db, identity, "held")
            except (Error, OSError, ValueError, TypeError, KeyError):
                pass
            return {"status": "needs-review", "retryable": False}, 503
        return {"status": "completed", "replayed": False, **answer}, 200
