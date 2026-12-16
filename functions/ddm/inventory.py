"""Timeweb read-only inventory, fail closed on inconsistent or partial scans."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.parse import urlencode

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


def scan(http, token, dnsname, ipv4):
    domains, records = {}, {}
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
            domains[row] = {"timeweb_domain_id": nr, "fqdn": dnsname(d.get("fqdn"))}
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
    return domains, records


def due(db, seconds: int) -> bool:
    if seconds < 1:
        return False
    state = db.get("system_state", "primary") or {}
    last = state.get("last_domain_sync_at")
    if last is None:
        return True
    try:
        when = datetime.fromisoformat(last)
        return (datetime.now(UTC) - when).total_seconds() >= seconds
    except (ValueError, TypeError):
        raise Error("invalid inventory watermark") from None


def reconcile(db, http, token, dnsname, ipv4) -> dict:
    proved = scan(http, token, dnsname, ipv4)
    if proved != scan(http, token, dnsname, ipv4):
        raise Error("inventory changed between consecutive full scans")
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
    if len(changes) > MAX_CHANGES:
        raise Error("inventory change cap; review manually")
    tx = db.begin()
    writing_commit = False
    try:
        for table, row, change, create in changes:
            if create:
                db.create(table, row, change, tx)
            else:
                db.change(table, row, change, tx)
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
    return {"changes": len(changes)}
