"""Read-only inventory of provider-declared subdomains, separate from DNS owners."""
from __future__ import annotations

import re

from .net import Error, key

TABLE = "subdomains"
MAX_SUBDOMAINS = 250
PARENT_ID = re.compile(r"tw-domain-[1-9][0-9]{0,18}")
CHILD_ID = re.compile(r"[1-9][0-9]{0,18}")


class CatalogUnverified(Error):
    """No changes are safe without a full pair of valid, stable catalog reads."""


def row_identity(parent, provider_id):
    return key("timeweb-subdomain", parent, provider_id)


def capture_zone(target, seen, parent, zone, children, dnsname):
    """Add only explicit Domain.subdomains entries from this parent."""
    if not PARENT_ID.fullmatch(parent) or not isinstance(children, list):
        raise CatalogUnverified("provider subdomain collection missing or malformed")
    if len(children) > MAX_SUBDOMAINS - len(target):
        raise CatalogUnverified("provider subdomain catalog cap exceeded")
    for child in children:
        if not isinstance(child, dict) or type(child.get("id")) is not int or not 1 <= child["id"] < 2**63:
            raise CatalogUnverified("invalid provider subdomain identity")
        raw = child.get("fqdn")
        if not isinstance(raw, str) or not raw or raw != raw.strip():
            raise CatalogUnverified("invalid provider subdomain name")
        try:
            fqdn = dnsname(raw.lower())
        except (Error, ValueError, TypeError):
            raise CatalogUnverified("invalid provider subdomain name") from None
        if not fqdn.endswith("." + zone):
            raise CatalogUnverified("provider subdomain is not a child of its parent")
        provider_id = str(child["id"])
        row = row_identity(parent, provider_id)
        if row in target or (parent, fqdn) in seen:
            raise CatalogUnverified("duplicate provider subdomain")
        seen.add((parent, fqdn))
        # linked_ip and undocumented optional metadata don't define the catalog
        # and may change independently. No management flags are created.
        target[row] = {"timeweb_subdomain_id": provider_id, "domain_row_id": parent, "fqdn": fqdn}


def prepare(db, source, touched):
    """Plan add/reactivate/update/tombstone; no database or provider writes."""
    current = {}
    for previous in db.rows(TABLE, cap=MAX_SUBDOMAINS):
        identity, parent, provider_id = (previous.get(k) for k in ("$id", "domain_row_id", "timeweb_subdomain_id"))
        if (
            not isinstance(parent, str) or not PARENT_ID.fullmatch(parent)
            or not isinstance(provider_id, str) or not CHILD_ID.fullmatch(provider_id)
            or int(provider_id) >= 2**63 or identity != row_identity(parent, provider_id)
            or type(previous.get("is_active")) is not bool
            or not isinstance(previous.get("fqdn"), str)
            or not isinstance(previous.get("first_seen_at"), str)
        ):
            raise CatalogUnverified("stored subdomain catalog row identity differs")
        current[identity] = previous
    changes = []
    for identity, child in sorted(source.items()):
        before = current.get(identity)
        if before is None:
            changes.append((TABLE, identity, child | {
                "is_active": True, "first_seen_at": touched, "updated_at": touched,
            }, True))
        elif before["fqdn"] != child["fqdn"] or not before["is_active"]:
            changes.append((TABLE, identity, {
                "fqdn": child["fqdn"], "is_active": True, "updated_at": touched,
            }, False))
    for identity, before in sorted(current.items()):
        if before["is_active"] and identity not in source:
            changes.append((TABLE, identity, {"is_active": False, "updated_at": touched}, False))
    return changes
