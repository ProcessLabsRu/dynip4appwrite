"""Plan, inspect, or create an empty exact Appwrite TablesDB schema; never modify rows."""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import stat
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from schema import full_manifest

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,35}")
STAGING_DB = re.compile(r"ddm-[a-f0-9]{12}-staging")
SPEC = full_manifest()["tables"]
SUBDOMAIN_TABLE = "subdomains"
BASE_TABLES = frozenset(SPEC) - {SUBDOMAIN_TABLE}


class Refused(RuntimeError):
    pass


class Conflict(Refused):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def target(endpoint, project, database):
    url = urlsplit(endpoint.rstrip("/"))
    if (
        url.scheme != "https" or not url.hostname or url.username is not None
        or url.password is not None or url.port not in (None, 443) or url.path != "/v1"
        or url.fragment or url.query or not ID.fullmatch(project)
        or not (database == "ddm-production" or STAGING_DB.fullmatch(database))
    ):
        raise Refused("require exact HTTPS /v1 endpoint, project ID and supported database ID")
    return url.geturl()


def key_from_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        meta = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o600
            or meta.st_uid != os.getuid() or meta.st_nlink != 1
        ):
            raise Refused("require a regular owner-only (0600) key file")
        data = file.read(4097).removesuffix(b"\n")
        if not 24 <= len(data) <= 4096 or not all(33 <= c <= 126 for c in data):
            raise Refused("unexpected key format")
        return data.decode("ascii")


class API:
    def __init__(self, base, project, key):
        self.base = base
        self.headers = {"X-Appwrite-Project": project, "X-Appwrite-Key": key,
                        "Accept": "application/json", "Content-Type": "application/json"}
        self.client = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))

    def call(self, method, path, *, payload=None, missing=False):
        request = Request(self.base + "/" + path, headers=self.headers, method=method,
                          data=None if payload is None else json.dumps(payload).encode())
        try:
            with self.client.open(request, timeout=15) as result:
                data = result.read(131073)
        except HTTPError as error:
            if error.code == 404 and missing:
                return None
            if error.code == 409 and method == "POST":
                raise Conflict("create conflict; read exact resource") from None
            raise Refused(f"Appwrite returned HTTP {error.code} during {method}; inspect before retrying") from None
        except (URLError, TimeoutError, OSError):
            raise Refused(f"Appwrite {method} transport result not verified; inspect before retrying") from None
        try:
            if len(data) > 131072:
                raise ValueError()
            decoded = json.loads(data)
            if not isinstance(decoded, dict):
                raise ValueError()
            return decoded
        except (ValueError, UnicodeError):
            raise Refused("unexpected Appwrite metadata") from None


def names(result, field, prop):
    entries = result.get(field)
    if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
        raise Refused("invalid schema metadata list")
    mapped = {item.get(prop): item for item in entries}
    if not all(isinstance(key, str) for key in mapped) or not len(mapped) == len(entries) == result.get("total"):
        raise Refused("incomplete or duplicated schema metadata")
    return mapped


def column_equal(actual, spec, ready):
    native = "string" if spec["type"] in {"varchar", "text"} else spec["type"]
    return (
        actual.get("key") == spec["key"]
        and actual.get("type") in {spec["type"], native}
        and actual.get("array") is False
        and actual.get("required") is spec["required"]
        and ("size" not in spec or actual.get("size") == spec["size"])
        and not actual.get("encrypt", False)
        and actual.get("default") is None
        and (not ready or actual.get("status") == "available")
    )


def index_equal(actual, spec, ready):
    return (
        all(actual.get(key) == value for key, value in spec.items())
        and (not ready or actual.get("status") == "available")
    )


def inspect(api, dbid, *, partial=False, empty=False, optional_partial_table=None):
    base = f"tablesdb/{dbid}"
    db = api.call("GET", base, missing=partial)
    if db is None and partial:
        return set()
    if db.get("$id") != dbid or db.get("name") != dbid or db.get("enabled") is not True:
        raise Refused("database identity, name or enablement differs")
    listing = names(api.call("GET", base + "/tables"), "tables", "$id")
    mandatory = SPEC.keys() - {optional_partial_table}
    if set(listing) - SPEC.keys() or (not partial and not mandatory <= listing.keys()):
        raise Refused("unexpected managed tables")
    for table in sorted(listing):
        path = base + "/tables/" + table
        item = api.call("GET", path)
        if (
            item.get("$id") != table or item.get("name") != table or item.get("$permissions") != []
            or item.get("rowSecurity") is not False or item.get("enabled", True) is not True
        ):
            raise Refused(f"unsafe existing table policy: {table}")
        if empty:
            # Fetch at most one row only for zero/nonzero; no payload is logged.
            rows = api.call("GET", path + '/rows?queries%5B%5D=%7B%22method%22%3A%22limit%22%2C%22values%22%3A%5B1%5D%7D')
            if rows.get("total") != 0 or rows.get("rows") != []:
                raise Refused("initialization requires an empty database; use verify for existing deployments")
        table_partial = partial or table == optional_partial_table
        for group, eq in (("columns", column_equal), ("indexes", index_equal)):
            actual = names(api.call("GET", path + "/" + group), group, "key")
            expected = {spec["key"]: spec for spec in SPEC[table][group]}
            if set(actual) - expected.keys() or (not table_partial and actual.keys() != expected.keys()):
                raise Refused(f"unexpected {table} {group}")
            if any(not eq(v, expected[k], not table_partial) for k, v in actual.items()):
                raise Refused(f"incompatible {table} {group}")
    return set(listing)


def ensure(api, path, parent, payload):
    item = api.call("GET", path, missing=True)
    if item is not None:
        return item
    try:
        return api.call("POST", parent, payload=payload)
    except Conflict:
        return api.call("GET", path)


def await_index_or_column(api, path):
    for _ in range(60):
        item = api.call("GET", path)
        if item.get("status") == "available":
            return item
        if item.get("status") in {"failed", "stuck", "deleting"}:
            break
        time.sleep(0.5)
    raise Refused("schema resource not available; inspect before retrying")


def apply(api, dbid):
    inspect(api, dbid, partial=True, empty=True)
    base = "tablesdb/" + dbid
    db = ensure(api, base, "tablesdb", {"databaseId": dbid, "name": dbid, "enabled": True})
    if db.get("$id") != dbid or db.get("name") != dbid or db.get("enabled") is not True:
        raise Refused("created database identity not confirmed")
    for table in SPEC:
        ensure_table(api, base, table)
    return inspect(api, dbid, empty=True)


def ensure_table(api, base, table):
    spec = SPEC[table]
    path = base + "/tables/" + table
    obj = ensure(api, path, base + "/tables", {
        "tableId": table, "name": table, "permissions": [], "rowSecurity": False,
    })
    if obj.get("$id") != table or obj.get("$permissions") != [] or obj.get("rowSecurity") is not False:
        raise Refused("created table identity or ACL does not match")
    for col in spec["columns"]:
        target_path = path + "/columns/" + col["key"]
        ensure(api, target_path, path + "/columns/" + col["type"],
               {key: value for key, value in col.items() if key != "type"})
        if not column_equal(await_index_or_column(api, target_path), col, True):
            raise Refused("created column differs")
    for index in spec["indexes"]:
        target_path = path + "/indexes/" + index["key"]
        ensure(api, target_path, path + "/indexes", index)
        if not index_equal(await_index_or_column(api, target_path), index, True):
            raise Refused("created index differs")


def upgrade_subdomains(api, dbid):
    # Preflight every pre-existing base table before writing; no access to
    # their rows, no modifications to their columns, indexes or permissions.
    found = inspect(api, dbid, optional_partial_table=SUBDOMAIN_TABLE)
    if not BASE_TABLES <= found:
        raise Refused("additive upgrade requires the complete existing base schema")
    ensure_table(api, f"tablesdb/{dbid}", SUBDOMAIN_TABLE)
    return inspect(api, dbid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "verify", "apply-empty", "upgrade-subdomains"))
    parser.add_argument("--endpoint")
    parser.add_argument("--project")
    parser.add_argument("--database")
    parser.add_argument("--confirm-empty-target")
    parser.add_argument("--confirm-additive-target")
    args = parser.parse_args()
    if args.action == "plan":
        print(json.dumps(full_manifest(), indent=2))
        return
    if not all((args.endpoint, args.project, args.database)):
        parser.error("specify --endpoint, --project and --database explicitly")
    if args.action == "apply-empty" and args.confirm_empty_target != args.project + "/" + args.database:
        parser.error("apply requires the exact --confirm-empty-target PROJECT_ID/DATABASE_ID")
    if args.action == "upgrade-subdomains" and args.confirm_additive_target != args.project + "/" + args.database:
        parser.error("upgrade requires exact --confirm-additive-target PROJECT_ID/DATABASE_ID")
    try:
        base = target(args.endpoint, args.project, args.database)
        file = os.environ.get("DDM_SCHEMA_KEY_FILE")
        if not file:
            raise Refused("DDM_SCHEMA_KEY_FILE must point to a protected key file")
        api = API(base, args.project, key_from_file(file))
        if args.action == "apply-empty":
            tables = apply(api, args.database)
        elif args.action == "upgrade-subdomains":
            tables = upgrade_subdomains(api, args.database)
        else:
            tables = inspect(api, args.database)
        print(f"Verified {len(tables)} private Appwrite TablesDB tables")
    except (Refused, OSError, ValueError, TypeError) as error:
        parser.exit(2, f"Schema stopped: {str(error) if isinstance(error, Refused) else type(error).__name__}.\n")


if __name__ == "__main__":
    main()
