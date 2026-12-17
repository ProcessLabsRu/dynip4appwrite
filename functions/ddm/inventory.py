"""Timeweb read-only inventory, fail closed on inconsistent or partial scans."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.parse import urlencode

from . import subdomain_catalog
from .net import Error
from .state import now_text

TIMEWEB = "https://api.timeweb.cloud"
PAGE_SIZE = 10
MAX_DOMAINS = 25
MAX_CHANGES = 70


def _get(http, token, path):
    code, body = http.request(
        "GET", TIMEWEB + path, headers={"Authorization": "Bearer " + token},
    )
    if code != 200:
        raise Error("inventory provider unavailable", code)
    try:
        data = json.loads(body)
    except (ValueError, UnicodeError):
        raise Error("invalid inventory response") from None
    if not isinstance(data, dict):
        raise Error("invalid inventory response")
    return data


def _list(data, attribute):
    rows = data.get(attribute)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise Error("invalid DNS inventory list")
    return rows


def _id(value):
    if type(value) is not int or not 1 <= value < 2**63:
        raise Error("invalid provider inventory identity")
    return str(value)


def scan(http, token, dnsname, ipv4, *, include_subdomains=False):
    domains, records, children = {}, {}, {}
    child_names = set()
    total = None
    for page in range(25):
        q = urlencode({"limit": PAGE_SIZE, "offset": page * PAGE_SIZE,
                       "sort": "idn_name", "order": "asc"})
        response = _get(http, token, "/api/v1/domains?" + q)
        batch = _list(response, "domains")
        meta = response.get("meta")
        current_total = meta.get("total") if isinstance(meta, dict) else None
        if type(current_total) is not int or current_total < 0 or current_total > MAX_DOMAINS:
            raise Error("unproven or oversized domains inventory")
        if total is None:
            total = current_total
        if current_total != total or len(batch) != min(PAGE_SIZE, total - len(domains)):
            raise Error("domain page changed during inventory")
        for d in batch:
            nr = _id(d.get("id"))
            row = "tw-domain-" + nr
            if row in domains:
                raise Error("duplicate domain inventory identity")
            zone = dnsname(d.get("fqdn"))
            domains[row] = {"timeweb_domain_id": nr, "fqdn": zone}
            if include_subdomains:
                subdomain_catalog.capture_zone(children, child_names, row, zone, d.get("subdomains"), dnsname)
        if len(domains) == total:
            break
    if total is None or total != len(domains):
        raise Error("incomplete domain inventory")
    for d, row in domains.items():
        zone = row["fqdn"]
        response = _get(http, token, "/api/v2/domains/" + zone + "/dns-records")
        dns = _list(response, "dns_records")
        meta = response.get("meta")
        if isinstance(meta, dict) and (type(meta.get("total")) is not int or meta["total"] != len(dns)):
            raise Error("incomplete record inventory")
        for record in dns:
            if "type" not in record:
                raise Error("missing provider record type")
            if record["type"] != "A":
                continue
            nr = _id(record.get("id"))
            rowid = "tw-record-" + nr
            values = record.get("data")
            ttl = record.get("ttl")
            if (
                rowid in records or not isinstance(values, dict) or record.get("fqdn") != zone
                or type(ttl) is not int or not 0 <= ttl < 2**31
            ):
                raise Error("ambiguous provider A inventory")
            sub = values.get("subdomain", "")
            if not isinstance(sub, str):
                raise Error("invalid provider A subdomain")
            try:
                value = ipv4(values.get("value", ""))
            except (ValueError, TypeError, AttributeError):
                raise Error("invalid provider A address") from None
            fqdn = dnsname(sub + "." + zone) if sub else zone
            records[rowid] = {
                "timeweb_record_id": nr, "domain_row_id": d, "name": fqdn,
                "type": "A", "value": value, "ttl": ttl,
            }
    return (domains, records, children) if include_subdomains else (domains, records)


def due(db, seconds: int) -> bool:
    if seconds < 1:
        return False
    state = db.get("system_state", "primary") or {}
    last = state.get("last_domain_sync_at")
    if last is None:
        return True
    try:
        when = datetime.fromisoformat(last)
        current = datetime.now(UTC)
        if when.tzinfo is None or when > current:
            raise ValueError()
        # Align to UTC epoch slots, rather than delaying each run by the
        # previous start/finish time. Failures leave the watermark unchanged.
        return current.timestamp() // seconds > when.timestamp() // seconds
    except (ValueError, TypeError):
        raise Error("invalid inventory watermark") from None


def read_consistent(http, token, dnsname, ipv4, *, include_subdomains=False):
    proved = scan(http, token, dnsname, ipv4, include_subdomains=include_subdomains)
    again = scan(http, token, dnsname, ipv4, include_subdomains=include_subdomains)
    if proved[:2] != again[:2]:
        raise Error("inventory changed between consecutive full scans")
    if include_subdomains and proved[2] != again[2]:
        raise subdomain_catalog.CatalogUnverified("subdomain inventory changed between consecutive full scans")
    return proved


def prepare(db, proved):
    changes = []
    touched = now_text()
    for table, assignment, flag in (
        ("domains", proved[0], "is_monitoring"), ("dns_records", proved[1], "is_managed"),
    ):
        known = {row["$id"]: row for row in db.rows(table, cap=1000)}
        if table == "domains" and known and not assignment:
            raise Error("empty provider inventory cannot deactivate existing domains")
        for row_id, target in assignment.items():
            previous = known.get(row_id)
            if previous is None:
                changes.append((table, row_id, target | {
                    flag: False, "is_active": True, "created_at": touched,
                    "updated_at": touched, "last_synced_at": touched,
                }, True))
            elif previous.get(flag) is not True:
                # Do not silently restore an inactive row; operator can opt in again.
                differences = {k: v for k, v in target.items() if previous.get(k) != v}
                if differences:
                    changes.append((table, row_id, differences | {
                        "updated_at": touched, "last_synced_at": touched,
                    }, False))
            # For managed entries never overwrite name, TTL or cached baseline from discovery.
        for row_id, old in known.items():
            if row_id not in assignment and old.get("is_active") is True:
                changes.append((table, row_id, {"is_active": False, "updated_at": touched}, False))
    child_changes = None
    if len(proved) == 3:
        child_changes = subdomain_catalog.prepare(db, proved[2], touched)
        changes.extend(child_changes)
    if len(changes) > MAX_CHANGES:
        raise Error("inventory change cap; review manually")
    return changes, touched, len(child_changes) if child_changes is not None else None


def apply(db, prepared, *, advance_watermark=True):
    changes, touched, child_count = prepared
    result = {"changes": len(changes) - (child_count or 0)}
    if child_count is not None:
        result["subdomain_changes"] = child_count
    if not changes and not advance_watermark:
        return result
    tx = db.begin()
    writing_commit = False
    try:
        for table, row, change, create in changes:
            if create:
                db.create(table, row, change, tx)
            else:
                db.change(table, row, change, tx)
        if advance_watermark:
            db.change("system_state", "primary", {
                "last_domain_sync_at": touched, "updated_at": touched,
            }, tx, upsert=True)
        writing_commit = True
        db.finish(tx, "commit")
    except Error:
        if not writing_commit:
            try:
                db.finish(tx, "rollback")
            except Error:
                pass
        raise
    return result


def reconcile(db, http, token, dnsname, ipv4, *, include_subdomains=False):
    proved = read_consistent(http, token, dnsname, ipv4, include_subdomains=include_subdomains)
    return apply(db, prepare(db, proved))
