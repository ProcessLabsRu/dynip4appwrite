import hashlib
import io
import json
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path

from build_bundle import FILES, bundle
from build_check import ROOT, verify
from schema import full_manifest
from tables import SPEC, Refused, apply, inspect, target, upgrade_subdomains


class FixtureAPI:
    def __init__(self):
        self.items = {}
        self.posts = []
        self.nonempty = set()

    def call(self, method, path, *, payload=None, missing=False):
        if method == "POST":
            self.posts.append(path)
            if path == "tablesdb":
                dest = path + "/" + payload["databaseId"]
                obj = {"$id": payload["databaseId"], **payload}
            elif path.endswith("/tables"):
                dest = path + "/" + payload["tableId"]
                obj = {"$id": payload["tableId"], "$permissions": payload["permissions"],
                       "rowSecurity": payload["rowSecurity"], "name": payload["name"]}
            elif path.endswith("/indexes"):
                dest = path + "/" + payload["key"]
                obj = {"status": "available", **payload}
            else:
                parent, kind = path.rsplit("/", 1)
                dest = parent + "/" + payload["key"]
                obj = {"type": kind, "array": False, "status": "available", **payload}
            assert dest not in self.items
            self.items[dest] = obj
            return obj
        assert method == "GET"
        if "/rows?" in path:
            exists = path.split("/rows?")[0] in self.nonempty
            return {"total": int(exists), "rows": [{}] if exists else []}
        if path not in self.items and path.endswith(("/tables", "/columns", "/indexes")):
            field = path.rsplit("/", 1)[-1]
            rows = [item for name, item in self.items.items() if name.rsplit("/", 1)[0] == path]
            return {field: rows, "total": len(rows)}
        if not missing:
            assert path in self.items, path
        return self.items.get(path)


class PackageTests(unittest.TestCase):
    def test_bundle_reproducibility_and_exact_allowlist(self):
        blob, manifest = bundle()
        self.assertEqual(blob, bundle()[0])
        self.assertEqual(manifest, verify())
        with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
            self.assertEqual(set(archive.getnames()), set(FILES) | {"RELEASE.json"})
            for path, digest in manifest["files"].items():
                self.assertEqual(hashlib.sha256(archive.extractfile(path).read()).hexdigest(), digest)

    def test_build_rejects_source_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "function"
            shutil.copytree(ROOT, copy)
            (copy / "ip_cycle.py").write_text("raise RuntimeError")
            with self.assertRaises(ValueError):
                verify(copy)

    def test_cli_deployment_manifest_is_singular_and_disarmed(self):
        conf = json.loads((ROOT.parent / "appwrite.config.json").read_bytes())
        self.assertTrue(conf["endpoint"].endswith(".invalid/v1"))
        f, = conf["functions"]
        self.assertEqual(f["runtime"], "python-3.12")
        self.assertEqual(f["path"], "functions")
        self.assertEqual(f["entrypoint"], "ip_cycle.py")
        self.assertFalse(f["enabled"] or f["schedule"] or f["execute"] or f["events"] or f["interval"])
        self.assertEqual(f["scopes"], ["rows.read", "rows.write"])

    def test_schema_idempotent_and_preserves_nonempty(self):
        db = "ddm-0123456789ab-staging"
        api = FixtureAPI()
        self.assertEqual(len(SPEC), 12)
        self.assertEqual(len(apply(api, db)), 12)
        count = len(api.posts)
        self.assertEqual(len(apply(api, db)), 12)
        self.assertEqual(len(api.posts), count)
        api.nonempty.add(f"tablesdb/{db}/tables/dns_records")
        with self.assertRaises(Refused):
            apply(api, db)
        self.assertEqual(len(api.posts), count)
        self.assertEqual(len(inspect(api, db)), 12)

    def test_public_acl_detected_before_schema_post(self):
        db = "ddm-0123456789ab-staging"
        api = FixtureAPI()
        apply(api, db)
        old = len(api.posts)
        api.items[f"tablesdb/{db}/tables/dns_records"]["$permissions"] = ['read("any")']
        with self.assertRaises(Refused):
            apply(api, db)
        self.assertEqual(len(api.posts), old)

    def test_additive_upgrade_does_not_read_or_modify_base_rows(self):
        db = "ddm-0123456789ab-staging"
        api = FixtureAPI()
        apply(api, db)
        base = f"tablesdb/{db}/tables"
        catalog = base + "/subdomains"
        api.items = {k:v for k,v in api.items.items() if not k.startswith(catalog)}
        api.nonempty.add(base + "/dns_records")
        api.posts.clear()
        base_before = dict(api.items)
        self.assertEqual(len(upgrade_subdomains(api, db)), 12)
        self.assertTrue(all(path == base or path.startswith(catalog+"/") for path in api.posts))
        self.assertEqual({k:v for k,v in api.items.items() if not k.startswith(catalog)}, base_before)
        api.posts.clear()
        self.assertEqual(len(upgrade_subdomains(api, db)), 12)
        self.assertEqual(api.posts, [])
        api.items.pop(base + "/domains")
        with self.assertRaises(Refused):
            upgrade_subdomains(api, db)
        self.assertEqual(api.posts, [])

    def test_target_blocks_malformed_or_ambiguous_endpoint(self):
        ok = "https://appwrite.example.invalid/v1"
        self.assertEqual(target(ok,"abcde","ddm-production"), ok)
        for endpoint in ("http://appwrite.example.invalid/v1", "https://user@host.invalid/v1",
                         "https://host.invalid:444/v1", "https://host.invalid/v1?query=1",
                         "https://host.invalid/v1#fragment"):
            with self.assertRaises(Refused):
                target(endpoint, "abcde", "ddm-production")
        with self.assertRaises(Refused):
            target(ok,"abcde","other")
        self.assertEqual(full_manifest()["databaseId"], "ddm-production")
