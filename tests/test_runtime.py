import copy
import hashlib
import io
import json
import ssl
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from build_bundle import FILES, bundle
from ddm.cycle import IP_SOURCES, do_cycle
from ddm.maxflow import handle_webhook, send_pending
from ddm.net import Error, Http, Tables
from ddm.runtime import _auth_key, _cycle_config, cycle_main
from ddm.state import Busy
from schema import manifest

OLD, NEW = "198.51.100.40", "203.0.113.92"
SECRET = "safe-secret-for-fixture-only-1234567"
NOW = 1_798_000_000_000
HEAD = {"content-type": "application/json", "X-Max-Bot-Api-Secret": SECRET}


class DB:
    database = "fixture-staging"

    def __init__(self):
        self.items = {}
        self.transactions = {}
        self.seq = 0

    def get(self, table, row, tx=None):
        data = self.transactions[tx] if tx else self.items
        return copy.deepcopy(data.get((table, row)))

    def create(self, table, row, data, tx=None):
        source = self.transactions[tx] if tx else self.items
        if (table, row) in source:
            raise Error("conflict", 409)
        source[table, row] = data.copy() | {"$id": row}
        return self.get(table, row, tx)

    def change(self, table, row, data, tx=None, *, upsert=False):
        source = self.transactions[tx] if tx else self.items
        if (table, row) not in source:
            if upsert:
                self.create(table, row, data, tx)
            else:
                raise Error("missing", 404)
        else:
            source[table, row].update(data)

    def delete(self, table, row):
        del self.items[table, row]

    def rows(self, table, filters=(), cap=1000):
        for (t, _), v in sorted(self.items.items()):
            if t == table and all(v.get(q["attribute"]) in q["values"] for q in filters):
                yield copy.deepcopy(v)

    def begin(self):
        self.seq += 1
        tx = str(self.seq)
        self.transactions[tx] = copy.deepcopy(self.items)
        return tx

    def finish(self, tx, act):
        data = self.transactions.pop(tx)
        if act == "commit":
            self.items = data


class HTTP:
    def __init__(self):
        self.methods = []
        self.remote = OLD
        self.ip = NEW
        self.patch = "success"
        self.notify = "success"

    def remaining(self):
        return 80

    def request(self, method, url, *, data=None, headers=None, via=None, seconds=5):
        self.methods.append((method, url))
        if "tracker.ru" in url:
            return 500, b"not an IP"
        if "ipify" in url:
            return 200, self.ip.encode()
        if "timeweb" in url and method == "GET":
            return 200, json.dumps({"dns_records": [{
                "id": 13, "type": "A", "ttl": 600, "fqdn": "test.example",
                "data": {"subdomain": "www", "value": self.remote},
            }]}).encode()
        if "timeweb" in url:
            assert method == "PATCH" and "/www.test.example/dns-records/13" in url
            assert data == {"type": "A", "ttl": 600, "value": self.ip}
            if self.patch != "timeout-old":
                self.remote = data["value"]
            if self.patch.startswith("timeout"):
                raise Error("transport")
            return 200, b"{}"
        if "max.ru" in url:
            assert method == "POST"
            if self.notify == "timeout":
                raise Error("transport")
            return 200, b"{}"
        raise AssertionError("unexpected external service")


def seed():
    db = DB()
    db.create("system_state", "primary", {"current_ip": NEW})
    db.create("domains", "tw-domain-14", {
        "fqdn": "test.example", "timeweb_domain_id": "14", "is_monitoring": True, "is_active": True,
    })
    db.create("dns_records", "tw-record-13", {
        "domain_row_id": "tw-domain-14", "timeweb_record_id": "13", "name": "www.test.example",
        "type": "A", "is_active": True, "is_managed": True, "ttl": 600, "value": OLD,
    })
    db.create("max_subscribers", "max-778", {
        "user_id": "778", "is_active": True, "subscribed_at": "2026-01-01T00:00:00Z",
    })
    return db


def webhook(db, command, *, tick=NOW, mid="mid-1", headers=HEAD, kind="message_created"):
    event = {"timestamp": tick, "update_type": kind}
    if kind == "message_created":
        event["message"] = {
            "recipient": {"chat_type": "dialog", "user_id": 45, "chat_id": 1},
            "sender": {"user_id": 778, "username": "fixture-user"},
            "body": {"mid": mid, "text": command},
        }
    else:
        event["chat_id"] = 1
        event["user"] = {"user_id": 778}
    return handle_webhook(
        db, "POST", "/", headers, json.dumps(event).encode(),
        secret=SECRET, bot_id="45", now_ms=NOW,
    )


class RuntimeTests(unittest.TestCase):
    def test_artifact_reproducible_and_digest_files_allowlisted(self):
        a, meta = bundle()
        b, _ = bundle()
        self.assertEqual(a, b)
        self.assertEqual(set(meta["files"]), set(FILES))
        with tarfile.open(fileobj=io.BytesIO(a), mode="r:gz") as tar:
            self.assertEqual(set(tar.getnames()), set(FILES) | {"RELEASE.json"})
            self.assertTrue(all(f.mtime == 0 for f in tar))
        self.assertEqual(manifest()["runtime"], "python-3.12")

    def test_appwrite_imports_fresh_extracted_namespace_package(self):
        code, meta = bundle()
        with tempfile.TemporaryDirectory() as work:
            source = Path(work, "function")
            source.mkdir()
            with tarfile.open(fileobj=io.BytesIO(code), mode="r:gz") as tar:
                tar.extractall(source, filter="data")
            check = (
                "import importlib, sys;"
                "sys.path.insert(0, sys.argv[1]);"
                "for_name = ('ip_cycle', 'max_webhook');"
                "mods = [importlib.import_module('function.' + n) for n in for_name];"
                "assert all(callable(mod.main) for mod in mods);"
                "assert 'ddm' not in sys.modules;"
                "assert sys.modules['function.ddm.runtime'].release() == sys.argv[2]"
            )
            subprocess.run(
                [sys.executable, "-I", "-c", check, work, meta["fingerprint"]],
                cwd=work, check=True, capture_output=True, timeout=5,
            )

    def test_dns_only_cycle_reconciles_with_zero_notification_effects(self):
        db, net = seed(), HTTP()
        db.change("system_state", "primary", {"current_ip": OLD})
        with (
            patch("ddm.cycle.subscribers", side_effect=AssertionError("MAX read")),
            patch("ddm.cycle.send_pending", side_effect=AssertionError("MAX send")),
            patch("ddm.emailflow.send_pending_email", side_effect=AssertionError("email send")),
        ):
            result = do_cycle(db, net, mode="armed", timeweb_token="fixtures-only",
                              no_notifications=True, slot=320)
        self.assertEqual(result["outcome"], "CHANGED")
        self.assertEqual(result["notifications"], "disabled")
        self.assertEqual(result["sent"], 0)
        self.assertEqual(result["dns_issues"], 0)
        self.assertEqual(db.get("dns_records", "tw-record-13")["value"], NEW)
        self.assertEqual([m for m, _ in net.methods].count("PATCH"), 1)
        self.assertFalse(any(e["kind"] in {"max", "email"} for e in db.rows("ddm_effects")))
        self.assertEqual(next(db.rows("ip_events"))["status"], "COMPLETED")

    def test_dns_only_mode_rejects_any_notifier_and_reports_provider_drift(self):
        db, net = seed(), HTTP()
        net.remote = "203.0.113.81"
        with self.assertRaises(Error):
            do_cycle(db, net, mode="armed", timeweb_token="fixtures-only", max_token="old",
                     no_notifications=True, slot=321)
        result = do_cycle(db, net, mode="armed", timeweb_token="fixtures-only",
                          no_notifications=True, slot=321)
        self.assertEqual(result["dns_issues"], 1)
        self.assertFalse(any(method == "PATCH" for method, _ in net.methods))

    def test_dns_only_runtime_requires_exact_env_and_native_scheduler(self):
        release = "a" * 64
        env = {
            "DDM_MODE": "armed", "DDM_DATABASE_ID": "ddm-production",
            "DDM_ARM_CONFIRM": "ddm-production", "DDM_PROJECT_ID": "project",
            "DDM_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_PROJECT_ID": "project",
            "APPWRITE_FUNCTION_ID": "fn", "DDM_TRUST_APPWRITE_SCHEDULER": "1",
            "DDM_NOTIFY_CHANNEL": "none", "DDM_ENABLE_DNS_ONLY": "1",
            "DDM_DNS_RELEASE_CONFIRM": release, "DDM_TABLES_AUTH": "ephemeral",
            "DDM_TIMEWEB_TOKEN": "synthetic", "DDM_CONTROL_SECRET": SECRET,
        }
        req = SimpleNamespace(
            path="/", method="POST", headers={"x-appwrite-trigger": "schedule"},
        )
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda obj, code=200: (code, obj)))
        with (
            patch("ddm.runtime.release", return_value=release),
            patch("ddm.runtime.tables", return_value=(object(), object())),
            patch("ddm.runtime.do_cycle", return_value={}) as cycle,
        ):
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertTrue(cycle.call_args.kwargs["no_notifications"])
            self.assertIsNone(cycle.call_args.kwargs["max_token"])
            self.assertIsNone(cycle.call_args.kwargs["email_messaging"])
            for mismatch in (
                {"DDM_DNS_RELEASE_CONFIRM": "b" * 64}, {"DDM_ENABLE_DNS_ONLY": "0"},
                {"DDM_EMAIL_TARGET_ID": "old"}, {"DDM_SMTP_SECRET": "old"}, {"DDM_MAX_TOKEN": "old"},
                {"DDM_ENABLE_EMAIL": "1"}, {"DDM_TABLES_AUTH": "pinned"},
                {"DDM_DATABASE_ID": "fixture-staging", "DDM_ARM_CONFIRM": "fixture-staging"},
            ):
                self.assertEqual(cycle_main(ctx, env | mismatch)[0], 503)
            self.assertEqual(cycle.call_count, 1)
            req.headers = {"x-appwrite-trigger": "http", "X-DDM-Control-Secret": SECRET}
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["mode"], "dry-run")
            self.assertFalse(cycle.call_args.kwargs["no_notifications"])

    def test_dry_run_and_staging_do_not_contact_timeweb_or_max(self):
        db, net = seed(), HTTP()
        out = do_cycle(db, net, mode="dry-run")
        self.assertEqual(out["managed_records"], 1)
        self.assertEqual(len(list(db.rows("ip_checks"))), 0)
        self.assertEqual(do_cycle(db, net, mode="staging", slot=1)["outcome"], "UNCHANGED")
        self.assertEqual(len(list(db.rows("ip_checks"))), 1)
        self.assertTrue(all(method == "GET" and "example" not in url for method, url in net.methods))

    def test_dns_only_success_and_duplicate_scheduler(self):
        db, net = seed(), HTTP()
        out = do_cycle(db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=2)
        self.assertEqual(out, {"mode": "armed", "outcome": "UNCHANGED", "dns_results": 1, "sent": 1})
        self.assertEqual(db.get("dns_records", "tw-record-13")["value"], NEW)
        out = do_cycle(db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=2)
        self.assertEqual(out["outcome"], "ALREADY_CHECKED")
        self.assertEqual(sum(m == "PATCH" for m, u in net.methods), 1)
        self.assertEqual(sum("max.ru" in u for m, u in net.methods), 1)

    def test_ambiguous_dns_survives_next_slot_without_repeat(self):
        db, net = seed(), HTTP()
        net.patch = "timeout-old"
        for slot in (11, 12):
            do_cycle(db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=slot)
        self.assertEqual(sum(m == "PATCH" for m, u in net.methods), 1)
        self.assertEqual(db.get("dns_records", "tw-record-13")["value"], OLD)
        self.assertIn("held", {r["status"] for r in db.rows("ddm_effects") if r["kind"] == "dns"})
        net.remote = NEW
        do_cycle(db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=13)
        self.assertEqual(sum(m == "PATCH" for m, u in net.methods), 1)
        self.assertEqual(db.get("dns_records", "tw-record-13")["value"], NEW)

    def test_dns_drift_and_existing_lock_never_patch(self):
        db, net = seed(), HTTP()
        net.remote = "198.51.100.41"
        do_cycle(db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=15)
        self.assertFalse(any(m == "PATCH" for m, u in net.methods))
        db.create("ddm_locks", "dns-cycle", {"owner": "interrupted"})
        with self.assertRaises(Busy):
            do_cycle(db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=16)
        self.assertEqual(db.get("ddm_locks", "dns-cycle")["owner"], "interrupted")

    def test_webhook_secret_idempotent_order_and_stop_reply(self):
        db, net = seed(), HTTP()
        self.assertEqual(webhook(db, "/stop", headers={"content-type": "application/json"})[0], 401)
        self.assertTrue(db.get("max_subscribers", "max-778")["is_active"])
        self.assertEqual(webhook(db, "/unsubscribe", mid="a")[1]["status"], "accepted")
        self.assertEqual(webhook(db, "/unsubscribe", mid="a")[1]["status"], "duplicate")
        self.assertEqual(webhook(db, "/start", tick=NOW - 1, mid="b")[1]["status"], "stale")
        self.assertFalse(db.get("max_subscribers", "max-778")["is_active"])
        self.assertEqual(send_pending(db, net, "test-max"), 1)
        self.assertEqual(webhook(db, "/help", tick=NOW + 1, mid="h")[1]["status"], "accepted")
        self.assertEqual(send_pending(db, net, "test-max"), 1)
        self.assertEqual(webhook(db, "", kind="bot_started", tick=NOW + 2)[1]["status"], "accepted")
        self.assertTrue(db.get("max_subscribers", "max-778")["is_active"])
        self.assertEqual(webhook(db, "", kind="bot_stopped", tick=NOW + 3)[1]["status"], "accepted")
        self.assertFalse(db.get("max_subscribers", "max-778")["is_active"])
        self.assertEqual(send_pending(db, net, "test-max"), 0)

    def test_max_timeout_not_repeated(self):
        db, net = seed(), HTTP()
        webhook(db, "/help")
        net.notify = "timeout"
        self.assertEqual(send_pending(db, net, "test-max"), 0)
        self.assertEqual(send_pending(db, net, "test-max"), 0)
        self.assertEqual(sum("max.ru" in u for m, u in net.methods), 1)

    def test_public_runtime_route_cannot_run_scheduled_logic(self):
        req = SimpleNamespace(headers={}, path="/", method="POST")
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda data, code=200: (code, data)))
        self.assertEqual(cycle_main(ctx, {})[0], 401)

    def test_max_ca_validated_and_trusted_only_for_exact_provider(self):
        transport = Http()
        pem = Path(__file__).with_name("test-only-ca.pem").read_text(encoding="ascii")
        digest = hashlib.sha256(pem.encode("ascii")).hexdigest()
        with self.assertRaises(Error):
            transport.add_max_ca(pem, "0" * 64)
        not_only_certs = pem + "-----BEGIN PRIVATE KEY-----"
        with self.assertRaises(Error):
            transport.add_max_ca(
                not_only_certs, hashlib.sha256(not_only_certs.encode("ascii")).hexdigest(),
            )
        transport.add_max_ca(pem, digest)
        used = []

        class FakeConn:
            sock = None

            def __init__(self, _host, _port, *, timeout, context):
                used.append(context)

            def request(self, *args, **kw):
                pass

            def getresponse(self):
                return SimpleNamespace(status=200, read1=lambda _: b"")

            def close(self):
                pass

        with patch("ddm.net.http.client.HTTPSConnection", FakeConn):
            for host in ("platform-api2.max.ru", "appwrite.example", "api.timeweb.cloud", "max.ru"):
                transport.request("GET", "https://" + host + "/health")
        self.assertEqual(used, [transport.max_tls] + [transport.tls] * 3)
        self.assertTrue(transport.max_tls.check_hostname)
        self.assertEqual(transport.max_tls.verify_mode, ssl.CERT_REQUIRED)

    def test_ephemeral_key_requires_bound_identity_and_platform_trigger(self):
        env = {
            "DDM_PROJECT_ID": "project", "APPWRITE_FUNCTION_PROJECT_ID": "project",
            "DDM_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_ID": "fn",
            "DDM_TABLES_AUTH": "ephemeral", "APPWRITE_FUNCTION_TRIGGER": "http",
        }
        token = "ephemeral_header.payload.signature"
        req = SimpleNamespace(headers={"x-appwrite-trigger": "http", "x-appwrite-key": token})
        self.assertEqual(_auth_key(req, env), token)
        with self.assertRaises(Error):
            _auth_key(req, env | {"APPWRITE_FUNCTION_PROJECT_ID": "wrong"})
        with self.assertRaises(Error):
            _auth_key(req, env | {"DDM_TABLES_KEY": "explicit-pinned"})
        req.headers["x-appwrite-trigger"] = "schedule"
        self.assertEqual(_auth_key(req, env), token)
        req.headers["x-appwrite-trigger"] = "event"
        with self.assertRaises(Error):
            _auth_key(req, env)

    def test_scheduler_needs_opt_in_and_special_tick_is_synthetic_only(self):
        env = {
            "DDM_MODE": "staging", "DDM_PROJECT_ID": "project",
            "APPWRITE_FUNCTION_PROJECT_ID": "project", "DDM_FUNCTION_ID": "fn",
            "APPWRITE_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_TRIGGER": "http",
            "DDM_DATABASE_ID": "ddm-aabbccddee11-staging", "DDM_ALLOW_SYNTHETIC_TICK": "1",
            "DDM_CONTROL_SECRET": SECRET, "DDM_TRUST_APPWRITE_SCHEDULER": "1",
        }
        req = SimpleNamespace(
            path="/staging-tick", method="POST",
            headers={"x-appwrite-trigger": "http", "x-ddm-control-secret": SECRET},
        )
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda obj, code=200: (code, obj)))
        with (
            patch("ddm.runtime.tables", return_value=(object(), object())),
            patch("ddm.runtime.do_cycle", return_value={"mode": "fixture"}) as cycle,
        ):
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["mode"], "staging")
            env.pop("DDM_TRUST_APPWRITE_SCHEDULER")
            req.headers["x-appwrite-trigger"] = "schedule"
            self.assertEqual(cycle_main(ctx, env)[0], 404)
            req.headers.pop("x-ddm-control-secret")
            self.assertEqual(cycle_main(ctx, env)[0], 401)
            self.assertEqual(cycle.call_count, 1)

    def test_warm_runtime_authorizes_only_genuine_per_request_schedule_for_armed(self):
        env = {
            "DDM_MODE": "armed", "DDM_ARM_CONFIRM": "prod", "DDM_DATABASE_ID": "prod",
            "DDM_PROJECT_ID": "project", "APPWRITE_FUNCTION_PROJECT_ID": "project",
            "DDM_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_ID": "fn",
            "DDM_TRUST_APPWRITE_SCHEDULER": "1", "DDM_CONTROL_SECRET": SECRET,
            "DDM_NOTIFY_CHANNEL": "max", "DDM_MAX_SEND_TOKEN": "fixture",
            "APPWRITE_FUNCTION_TRIGGER": "http",  # stale cold-start hint, not trusted
        }
        req = SimpleNamespace(
            path="/dry-run", method="POST",
            headers={"x-appwrite-trigger": "http", "x-ddm-control-secret": SECRET},
        )
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda obj, code=200: (code, obj)))
        with (
            patch("ddm.runtime.release", return_value="bundled-fixture"),
            patch("ddm.runtime.tables", return_value=(object(), object())),
            patch("ddm.runtime.do_cycle", return_value={}) as cycle,
        ):
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["mode"], "dry-run")
            req.headers = {"x-appwrite-trigger": "schedule"}
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["mode"], "armed")
            env["APPWRITE_FUNCTION_TRIGGER"] = "schedule"
            req.headers = {"x-appwrite-trigger": "http"}
            self.assertEqual(cycle_main(ctx, env)[0], 401)
            req.headers["x-ddm-control-secret"] = SECRET
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["mode"], "dry-run")
            req.headers = {"x-appwrite-trigger": "schedule"}
            self.assertEqual(cycle_main(ctx, env | {"APPWRITE_FUNCTION_ID": "other"})[0], 401)
            self.assertEqual(cycle.call_count, 3)

    def test_tables_requires_direct_hop_but_keeps_public_host_for_tls(self):
        calls = []

        class FakeConn:
            sock = None

            def __init__(self, host, port, **kwargs):
                calls.append((host, port))

            def request(self, _method, _path, **kwargs):
                self._create_connection(("unused", 443), 1)

            def getresponse(self):
                data = iter([b'{"rows":[]}', b""])
                return SimpleNamespace(status=200, read1=lambda n: next(data))

            def close(self):
                pass

        with (
            patch("ddm.net.http.client.HTTPSConnection", FakeConn),
            patch("ddm.net.socket.create_connection", lambda addr, *a: calls.append(addr)),
        ):
            db = Tables(Http(), "https://appwrite.example/v1", "dokploy-traefik", "p", "db", "s")
            list(db.rows("system_state"))
        self.assertEqual(calls, [("appwrite.example", 443), ("dokploy-traefik", 443)])
        with self.assertRaises(Error):
            Tables(HTTP(), "https://appwrite.example/v1", "", "p", "db", "s")


class InventoryTests(unittest.TestCase):
    class Source(HTTP):
        def __init__(self, *, kind="stable"):
            super().__init__()
            self.scans = 0
            self.kind = kind

        def request(self, method, url, *, data=None, headers=None, via=None, seconds=5):
            if method == "GET" and "/api/v1/domains?" in url:
                self.scans += 1
                entries = (
                    [] if self.kind == "empty" else
                    [{"id": 14, "fqdn": "test.example"}, {"id": 15, "fqdn": "other.example"}]
                )
                if self.kind == "drifting" and self.scans > 1:
                    entries = entries[:1]
                return 200, json.dumps({"domains": entries, "meta": {"total": len(entries)}}).encode()
            if method == "GET" and "/api/v2/domains/other.example/" in url:
                return 200, json.dumps({"dns_records": [{
                    "id": 22, "type": "A", "ttl": 600, "fqdn": "other.example",
                    "data": {"value": OLD},
                }]}).encode()
            return super().request(method, url, data=data, headers=headers, via=via, seconds=seconds)

    def test_inventory_preserves_managed_baseline_and_disables_verified_absence(self):
        from ddm.cycle import dnsname, ipv4
        from ddm.inventory import reconcile

        db, net = seed(), self.Source()
        net.remote = "198.51.100.55"
        db.create("dns_records", "tw-record-99", {
            "domain_row_id": "tw-domain-14", "timeweb_record_id": "99", "name": "a.test.example",
            "type": "A", "is_active": True, "is_managed": True, "ttl": 600, "value": OLD,
        })
        result = reconcile(db, net, "test-tw", dnsname, ipv4)
        self.assertEqual(result["changes"], 3)
        self.assertEqual(net.scans, 2)
        self.assertEqual(db.get("dns_records", "tw-record-13")["value"], OLD)
        self.assertTrue(db.get("dns_records", "tw-record-13")["is_managed"])
        self.assertFalse(db.get("dns_records", "tw-record-22")["is_managed"])
        self.assertFalse(db.get("domains", "tw-domain-15")["is_monitoring"])
        self.assertFalse(db.get("dns_records", "tw-record-99")["is_active"])
        self.assertTrue(all(m == "GET" for m, u in net.methods))

    def test_incomplete_or_empty_inventory_does_not_change_any_row(self):
        from ddm.cycle import dnsname, ipv4
        from ddm.inventory import reconcile

        for kind in ("empty", "drifting"):
            db, net = seed(), self.Source(kind=kind)
            before = copy.deepcopy(db.items)
            with self.assertRaises(Error):
                reconcile(db, net, "test-tw", dnsname, ipv4)
            self.assertEqual(db.items, before)

    def test_event_durable_final_status_when_all_ip_messages_sent(self):
        db, net = seed(), HTTP()
        db.change("system_state", "primary", {"current_ip": OLD})
        result = do_cycle(
            db, net, mode="armed", timeweb_token="test-tw", max_token="test-max", slot=101,
        )
        self.assertEqual(result["outcome"], "CHANGED")
        self.assertEqual(result["sent"], 2)
        finished = list(db.rows("ip_events"))
        self.assertEqual(finished[0]["status"], "COMPLETED")
        self.assertTrue(finished[0]["processed_at"])


class CycleConfigTests(unittest.TestCase):
    def test_operator_defaults_and_exact_allowlisted_order(self):
        self.assertEqual(_cycle_config({}), (IP_SOURCES, 86400))
        self.assertEqual(_cycle_config({
            "DDM_IP_PROVIDERS": "api.ipify.org,tracker.ru",
            "DDM_INVENTORY_INTERVAL": "0",
        }), ((IP_SOURCES[1], IP_SOURCES[0]), 0))
        for value in ("1", "86400", "604800"):
            self.assertEqual(_cycle_config({"DDM_INVENTORY_INTERVAL": value})[1], int(value))

    def test_bad_values_fail_behind_auth_but_before_clients_in_each_control_path(self):
        for key, values in (
            ("DDM_IP_PROVIDERS", ("", "evil.invalid", "https://api.ipify.org",
                                  "api.ipify.org,api.ipify.org", "tracker.ru, api.ipify.org",
                                  "tracker.ru,", "tracker.ru:443", "API.IPIFY.ORG")),
            ("DDM_INVENTORY_INTERVAL", ("", "-1", "604801", "86400 ", "1.5", "00",
                                        "+1", "١", "9" * 100)),
        ):
            for value in values:
                for method, path in (("GET", "/health"), ("POST", "/dry-run")):
                    with self.subTest(key=key, value=value, path=path):
                        env = {key: value, "DDM_CONTROL_SECRET": SECRET}
                        context = SimpleNamespace(
                            req=SimpleNamespace(
                                headers={"x-ddm-control-secret": SECRET}, method=method, path=path,
                            ),
                            res=SimpleNamespace(json=lambda body, status=200: (status, body)),
                        )
                        with patch("ddm.runtime.tables") as tables:
                            self.assertEqual(cycle_main(context, env), (503, {"status": "unavailable"}))
                            tables.assert_not_called()
                        context.req.headers = {}
                        self.assertEqual(cycle_main(context, env), (401, {"status": "unauthorized"}))

    def test_dry_run_uses_requested_order_and_only_fixed_anonymous_https(self):
        http = HTTP()
        context = SimpleNamespace(
            req=SimpleNamespace(headers={"x-ddm-control-secret": SECRET}, method="POST", path="/dry-run"),
            res=SimpleNamespace(json=lambda body, status=200: (status, body)),
        )
        with patch("ddm.runtime.tables", return_value=(DB(), http)):
            status, body = cycle_main(context, {
                "DDM_CONTROL_SECRET": SECRET,
                "DDM_IP_PROVIDERS": "api.ipify.org,tracker.ru",
                "DDM_INVENTORY_INTERVAL": "0",
            })
        self.assertEqual((status, body["mode"], body["valid_ipv4"]), (200, "dry-run", True))
        self.assertEqual(http.methods, [("GET", "https://api.ipify.org")])
