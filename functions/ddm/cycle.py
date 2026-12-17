"""Single scheduled worker: durable IPv4, DNS, and selected notification effects."""
from __future__ import annotations

import ipaddress
import json
import re
import time
from uuid import NAMESPACE_URL, uuid5

from . import appriseflow, emailflow, inventory, telegramflow
from .maxflow import max_payload, send_pending
from .net import Error, key
from .state import equal, journal, now_text, singleton, status

IP_SOURCES = (
    ("tracker.ru", "https://tracker.ru/ip"),
    ("api.ipify.org", "https://api.ipify.org"),
    ("checkip.amazonaws.com", "https://checkip.amazonaws.com"),
    ("icanhazip.com", "https://icanhazip.com"),
)
TIMEWEB = "https://api.timeweb.cloud"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DECIMAL = re.compile(r"[1-9][0-9]{0,18}")


def ipv4(text: str) -> str:
    value = ipaddress.IPv4Address(text.strip())
    return str(value)


def probe(http, sources=IP_SOURCES) -> tuple[str | None, str | None]:
    for name, url in sources:
        if http.remaining() < 7:
            break
        try:
            code, content = http.request("GET", url, seconds=4)
            if code == 200 and len(content) <= 64:
                return ipv4(content.decode("ascii")), name
        except (Error, ValueError, UnicodeError):
            pass
    return None, None


def subscribers(db) -> list[str]:
    return [
        row["user_id"] for row in db.rows("max_subscribers", (equal("is_active", True),), cap=50)
        if row.get("is_active") is True
        and DECIMAL.fullmatch(str(row.get("user_id", "")))
    ]


def notices(db, selection, name, event, subject, text):
    channel, target = selection
    if channel == "email":
        return [emailflow.effect(target, key(name, event), subject, text)]
    if channel == "apprise":
        return [appriseflow.effect(target, key(name, event), subject, text)]
    if channel == "telegram":
        return [telegramflow.effect(target, key(name, event), subject, text)]
    if channel == "max":
        return [
            (key(f"max-{name}", event, uid), {
                "kind": "max", "record_key": uid, "status": "queued",
                "payload": max_payload(uid, text), "attempts": 0, "updated_at": now_text(),
            })
            for uid in subscribers(db)
        ]
    return []


def queue_rows(db, rows, tx=None):
    for identity, effect in rows:
        if tx is None:
            journal(db, identity, effect["kind"], effect["record_key"], effect["payload"])
        else:
            current = db.get("ddm_effects", identity, tx)
            if current is None:
                db.create("ddm_effects", identity, effect, tx)
            elif any(current.get(k) != effect[k] for k in ("kind", "record_key", "payload")):
                raise Error("notice identity mismatch")


def record_check(db, ip, source, check_id, *, selection, slot):
    known = db.get("ip_checks", check_id)
    if known:
        return known.get("outcome_status")
    tx = db.begin()
    writing_commit = False
    try:
        now = now_text()
        state = db.get("system_state", "primary", tx) or {}
        old = state.get("current_ip")
        outcome = (
            "FAILED" if ip is None else "INITIALIZED" if not old else "UNCHANGED"
            if old == ip else "CHANGED"
        )
        row = {
            "status": "FAILED" if ip is None else "SUCCESS",
            "checked_at": now, "created_at": now, "outcome_status": outcome,
        }
        if ip is None:
            row["error"] = "IP providers failed"
            if selection[0] == "email":
                queue_rows(db, notices(
                    db, selection, "probe-failed", slot // 72, "Dynamic IP: IPv4 не определён",
                    "Не удалось определить внешний IPv4. Настройки DNS не изменены.",
                ), tx)
        else:
            row.update(ip_address=ip, source=source)
            patch = {"last_ip_check_at": now, "current_ip": ip, "updated_at": now}
            if outcome == "CHANGED":
                row.update(previous_ip=old, event_id=check_id)
                patch.update(previous_ip=old, last_ip_change_at=now)
                db.create("ip_events", check_id, {
                    "old_ip": old, "new_ip": ip, "detected_at": now,
                    "status": "PENDING", "created_at": now,
                }, tx)
                rows = notices(
                    db, selection, "ip", check_id, "Dynamic IP: внешний IPv4 изменился",
                    f"Внешний IP изменился: {old} → {ip}",
                )
                db.create("ddm_effects", key("event", check_id), {
                    "kind": "event", "record_key": check_id, "status": "queued",
                    "payload": json.dumps([i for i, _ in rows]), "attempts": 0, "updated_at": now,
                }, tx)
                queue_rows(db, rows, tx)
            db.change("system_state", "primary", patch, tx, upsert=True)
        db.create("ip_checks", check_id, row, tx)
        writing_commit = True
        db.finish(tx, "commit")
        return outcome
    except Error:
        if writing_commit:
            known = db.get("ip_checks", check_id)
            if known and known.get("ip_address") == ip:
                return known["outcome_status"]
        else:
            try:
                db.finish(tx, "rollback")
            except Error:
                pass
        raise


def dnsname(value):
    if (
        not isinstance(value, str) or not 1 <= len(value) <= 253 or "." not in value
        or not all(LABEL.fullmatch(p) for p in value.split("."))
    ):
        raise Error("unsafe DNS name")
    return value


def target(domain, record, desired):
    zone = dnsname(domain["fqdn"])
    name = dnsname(zone if record["name"] in ("", "@") else record["name"])
    record_id = record["timeweb_record_id"]
    domain_id = domain["timeweb_domain_id"]
    if (
        not (name == zone or name.endswith("." + zone))
        or not isinstance(record_id, str) or not DECIMAL.fullmatch(record_id)
        or not isinstance(domain_id, str) or not DECIMAL.fullmatch(domain_id)
        or record["$id"] != "tw-record-" + record_id
        or domain["$id"] != "tw-domain-" + domain_id
        or record["domain_row_id"] != domain["$id"]
        or type(record["ttl"]) is not int or not 0 <= record["ttl"] < 2**31
        or record.get("is_active") is not True or record.get("is_managed") is not True
        or domain.get("is_active") is not True or domain.get("is_monitoring") is not True
        or record.get("type") != "A" or ipv4(record["value"]) != record["value"]
    ):
        raise Error("ineligible DNS record")
    return {
        "zone": zone, "name": name, "record_id": record_id, "domain": domain["$id"],
        "ttl": record["ttl"], "prior": record["value"], "desired": desired,
    }


def discover(db, ip):
    domains = {}
    filters = (equal("is_active", True), equal("is_managed", True), equal("type", "A"))
    for record in db.rows("dns_records", filters, cap=1000):
        did = record.get("domain_row_id")
        if not isinstance(did, str) or not did.startswith("tw-domain-"):
            continue
        if did not in domains:
            domains[did] = db.get("domains", did)
        domain = domains[did]
        if not domain:
            continue
        try:
            yield target(domain, record, ip)
        except (Error, ValueError, KeyError, TypeError):
            continue


def remote_value(http, token, want):
    if (
        not isinstance(want, dict) or dnsname(want["zone"]) != want["zone"]
        or (dnsname(want["name"]) != want["zone"] and not want["name"].endswith("." + want["zone"]))
        or not DECIMAL.fullmatch(want["record_id"])
    ):
        raise Error("unsafe journal DNS target")
    code, body = http.request(
        "GET", f"{TIMEWEB}/api/v2/domains/{want['zone']}/dns-records",
        headers={"Authorization": "Bearer " + token},
    )
    if code != 200:
        raise Error("Timeweb read unavailable", code)
    try:
        rows = json.loads(body)["dns_records"]
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError()
        found = [row for row in rows if str(row.get("id")) == want["record_id"]]
        if len(found) != 1:
            raise ValueError()
        row = found[0]
        data = row["data"]
        sub = data.get("subdomain", "")
        name = (sub + "." if sub else "") + row["fqdn"]
        if (
            type(row["id"]) is not int or row["type"] != "A" or row["fqdn"] != want["zone"]
            or dnsname(name) != want["name"]
            or type(row["ttl"]) is not int or row["ttl"] != want["ttl"]
        ):
            raise ValueError()
        return ipv4(data["value"])
    except (ValueError, KeyError, TypeError, UnicodeError, AttributeError, Error):
        raise Error("Timeweb record differs", 409) from None


def guard(db, want, snapshot, *, tx=None):
    state = db.get("system_state", "primary", tx) or {}
    if (
        state.get("current_ip") != want["desired"]
        or state.get("last_ip_check_at") != snapshot
    ):
        return False
    record = db.get("dns_records", "tw-record-" + want["record_id"], tx)
    domain = db.get("domains", want["domain"], tx)
    if not record or not domain:
        return False
    try:
        return target(domain, record, want["desired"]) == want
    except (Error, ValueError, KeyError, TypeError):
        return False


def confirm_dns(db, op_id, want, snapshot, selection):
    tx = db.begin()
    writing_commit = False
    try:
        # Stage journal status and cache update atomically, never re-create a removed row.
        db.change("ddm_effects", op_id, {"status": "done", "updated_at": now_text()}, tx)
        if guard(db, want, snapshot, tx=tx) and guard(db, want, snapshot):
            when = now_text()
            db.change("dns_records", "tw-record-" + want["record_id"], {
                "value": want["desired"], "last_synced_at": when, "updated_at": when,
            }, tx)
            if not guard(db, want, snapshot):
                db.finish(tx, "rollback")
                return
        queue_rows(db, notices(
            db, selection, "dns-confirm", op_id, "Dynamic IP: запись Timeweb DNS подтверждена",
            f"Timeweb DNS: {want['name']}: значение подтверждено.",
        ), tx)
        writing_commit = True
        db.finish(tx, "commit")
    except Error:
        if not writing_commit:
            try:
                db.finish(tx, "rollback")
            except Error:
                pass
        raise


def patch_dns(http, token, want):
    http.request(
        "PATCH", f"{TIMEWEB}/api/v2/domains/{want['name']}/dns-records/{want['record_id']}",
        headers={"Authorization": "Bearer " + token},
        data={"type": "A", "value": want["desired"], "ttl": want["ttl"]},
    )


def sync_dns(db, http, ip, token, check_id, selection, *, require_complete=False):
    report = []
    state = db.get("system_state", "primary") or {}
    watermark = state.get("last_ip_check_at")
    # Recover all ambiguous DNS attempts by readback, even if a newer IP was observed.
    uncertain = set()
    resolved = set()
    filters = (equal("kind", "dns"), equal("status", "held", "sending"))
    for op in db.rows("ddm_effects", filters, cap=1000):
        if http.remaining() < 12:
            if require_complete:
                raise Error("incomplete DNS readback due to deadline")
            return report
        wanted = json.loads(op["payload"])
        dns_id = wanted["record_id"]
        uncertain.add(dns_id)
        try:
            remote = remote_value(http, token, wanted)
        except Error:
            remote = None
        if remote == wanted["desired"]:
            # Clearing an old effect is not proof of today's A record.
            # Only mark a current, still eligible target as checked for the
            # complete manual report; otherwise discover rechecks it normally.
            current_match = not require_complete or (
                wanted["desired"] == ip and guard(db, wanted, watermark)
            )
            confirm_dns(db, op["$id"], wanted, watermark, selection)
            uncertain.discard(dns_id)
            if current_match:
                if not require_complete or dns_id not in resolved:
                    report.append((wanted["name"], "сверено"))
                resolved.add(dns_id)
        elif op["status"] == "sending":
            status(db, op["$id"], "held")
    for want in discover(db, ip):
        if http.remaining() < 17:
            if require_complete:
                raise Error("incomplete DNS reconciliation due to deadline")
            break
        if require_complete and want["record_id"] in resolved:
            continue
        if want["record_id"] in uncertain:
            if require_complete:
                report.append((want["name"], "предыдущая запись не подтверждена"))
            continue
        if not guard(db, want, watermark):
            if require_complete:
                report.append((want["name"], "локальная запись изменилась, без записи DNS"))
            continue
        try:
            remote = remote_value(http, token, want)
        except Error as error:
            if want["prior"] != ip or selection[0] in {"apprise", "email", "telegram", "none"}:
                report.append((want["name"], "несоответствие" if error.status == 409 else "нет чтения"))
            continue
        if remote == ip:
            # Operator-side convergence is not a license to rewrite a stale baseline.
            if want["prior"] != ip:
                report.append((want["name"], "уже совпадает, база без правок"))
            elif require_complete:
                report.append((want["name"], "сверено"))
            continue
        if remote != want["prior"] or want["prior"] == ip:
            report.append((want["name"], "дрейф, без записи"))
            continue
        payload = json.dumps(want, sort_keys=True, separators=(",", ":"))
        op_id = key("dns", check_id, want["record_id"])
        old = journal(db, op_id, "dns", want["record_id"], payload)
        if old.get("status") != "queued":
            continue
        if not guard(db, want, watermark):
            status(db, op_id, "stale")
            continue
        status(db, op_id, "sending", attempts=1)
        try:
            patch_dns(http, token, want)
        except Error:
            pass
        try:
            remote = remote_value(http, token, want)
        except Error:
            remote = None
        if remote == want["desired"]:
            confirm_dns(db, op_id, want, watermark, selection)
            report.append((want["name"], "обновлено"))
        else:
            status(db, op_id, "held")
            report.append((want["name"], "неопределённый ответ, без повтора"))
    return report


def finalize_events(db, http):
    filters = (equal("kind", "event"), equal("status", "done", "held"))
    for entry in db.rows("ddm_effects", filters, cap=1000):
        if http.remaining() < 5:
            break
        deliveries = [db.get("ddm_effects", r) for r in json.loads(entry["payload"])]
        states = {d.get("status") if d else None for d in deliveries}
        if states & {"queued", "sending", "accepted", None}:
            continue
        tx = db.begin()
        try:
            db.change("ip_events", entry["record_key"], {
                "status": "FAILED" if entry["status"] == "held" or states & {"blocked", "held"}
                else "COMPLETED",
                "processed_at": now_text(),
            }, tx)
            db.change("ddm_effects", entry["$id"], {"status": "finalized", "updated_at": now_text()}, tx)
            db.finish(tx, "commit")
        except Error:
            # Finalization only updates Appwrite; can be reconciled in a later execution.
            break


def do_cycle(
    db, http, *, mode, timeweb_token=None, max_token=None, email_messaging=None,
    slot=None, inventory_interval=0, no_notifications=False, telegram=None, apprise=None, ip_sources=IP_SOURCES,
    include_subdomains=False,
):
    if mode not in {"dry-run", "staging", "armed"}:
        raise Error("unrecognized execution mode")
    if mode == "armed" and (
        not timeweb_token or sum(bool(v) for v in (max_token, email_messaging, no_notifications, telegram, apprise)) != 1
    ):
        raise Error("select an explicit single notification policy in armed mode")
    selection = ("none", None)
    if mode == "armed" and not no_notifications:
        if apprise:
            selection = ("apprise", apprise.binding)
        elif telegram:
            selection = ("telegram", telegram.binding)
        else:
            selection = ("email", email_messaging.target) if email_messaging else ("max", None)
    ip, source = probe(http, ip_sources)
    if mode == "dry-run":
        eligible = sum(1 for _ in discover(db, ip)) if ip else 0
        return {"mode": mode, "valid_ipv4": ip is not None, "managed_records": eligible}
    if mode == "staging" and not db.database.endswith("-staging"):
        raise Error("staging database identity required")
    with singleton(db, "dns-cycle"):
        tick = slot if slot is not None else int(time.time()) // 300
        check_id = str(uuid5(NAMESPACE_URL, f"processlabs/ddm/cycle/{tick}"))
        if db.get("ip_checks", check_id) is not None:
            sent = (emailflow.send_pending_email(db, email_messaging)
                    if selection[0] == "email" else 0)
            if selection[0] == "email":
                finalize_events(db, http)
            elif selection[0] == "apprise":
                sent = appriseflow.send_pending(db, apprise)
            return {"mode": mode, "outcome": "ALREADY_CHECKED", "dns_results": 0, "sent": sent}
        outcome = record_check(db, ip, source, check_id, selection=selection, slot=tick)
        report = []
        sent = 0
        inventory_status = None
        if mode == "armed":
            live_ip = (db.get("system_state", "primary") or {}).get("current_ip")
            if ip and ip == live_ip and outcome != "FAILED":
                report = sync_dns(db, http, ip, timeweb_token, check_id, selection)
                diagnostics = [(fqdn, result) for fqdn, result in report
                               if result not in {"обновлено", "сверено"}]
                if selection[0] != "none" and (diagnostics or (outcome == "CHANGED" and not report)):
                    if selection[0] in {"apprise", "email", "telegram"}:
                        diagnostics = sorted(set(diagnostics))
                    text = "Timeweb DNS: " + (
                        "; ".join(f"{fqdn}: {result}" for fqdn, result in diagnostics)
                        if diagnostics else "управляемых A-записей для обновления нет."
                    )
                    diagnostic_identity = [ip, diagnostics or check_id]
                    if selection[0] == "max":
                        for uid in subscribers(db):
                            journal(
                                db, key("max-dns", ip, diagnostics or check_id, uid), "max", uid,
                                max_payload(uid, text),
                            )
                    else:
                        queue_rows(db, notices(
                            db, selection, "dns-alert", diagnostic_identity,
                            "Dynamic IP: Timeweb DNS требует внимания", text[:4000],
                        ))
        if outcome == "CHANGED":
            status(
                db, key("event", check_id),
                "held" if any(result not in {"обновлено", "сверено"} for _, result in report)
                else "done",
            )
        if selection[0] == "email":
            sent = emailflow.send_pending_email(db, email_messaging)
        elif selection[0] == "telegram":
            sent = telegramflow.send_pending(db, telegram)
        elif selection[0] == "max":
            sent = send_pending(db, http, max_token)
        finalize_events(db, http)
        if mode == "armed" and http.remaining() >= 30:
            try:
                if inventory.due(db, inventory_interval):
                    inventory_status = inventory.reconcile(
                        db, http, timeweb_token, dnsname, ipv4, include_subdomains=include_subdomains,
                    )
            except inventory.subdomain_catalog.CatalogUnverified:
                inventory_status = {"failed": True, "reason": "subdomain-catalog-unverified"}
            except Error:
                inventory_status = {"failed": True}
        # Do not let a slow Apprise send delay hourly inventory/DNS.
        if selection[0] == "apprise":
            sent = appriseflow.send_pending(db, apprise)
        result = {"mode": mode, "outcome": outcome, "dns_results": len(report), "sent": sent}
        if no_notifications:
            result["notifications"] = "disabled"
            result["dns_issues"] = sum(state not in {"обновлено", "сверено"} for _, state in report)
        if inventory_status is not None:
            result["inventory"] = inventory_status
        return result
