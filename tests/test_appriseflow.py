import base64
import json
import ssl
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ddm.appriseflow import Apprise, effect, send_pending
from ddm.cycle import do_cycle
from ddm.net import Error, Http
from ddm.runtime import cycle_main
from test_runtime import DB, HTTP, OLD, seed

URL = "https://notify.example.invalid/notify/personal"
USER = "fixture-user"
PASSWORD = "fixture-password-for-tests-only"
RELEASE = "a" * 64
TAG = "max"


class Net(HTTP):
    def __init__(self):
        super().__init__()
        self.calls = []
        self.remaining_time = 80
        self.result = (200, b'{"error":null,"details":[]}')

    def remaining(self):
        return self.remaining_time

    def request(self, method, url, *, data=None, headers=None, via=None, seconds=5):
        if url != URL:
            return super().request(method, url, data=data, headers=headers, via=via, seconds=seconds)
        self.calls.append((method, url, data, headers, via, seconds))
        if self.result is None:
            raise Error("transport")
        return self.result


class AppriseTests(unittest.TestCase):
    def test_scoped_https_tag_and_password_not_persisted(self):
        net = Net()
        client = Apprise(net, URL, USER, PASSWORD, TAG, connect_host="internal-gateway")
        selector, job = effect(client.binding, "event", "Subject", "Body")
        db = DB()
        db.create("ddm_effects", selector, job)
        self.assertEqual(send_pending(db, client), 1)
        self.assertEqual(send_pending(db, client), 0)
        method, url, data, head, via, timeout = net.calls[0]
        self.assertEqual((method, url, via, timeout), ("POST", URL, "internal-gateway", 8))
        self.assertEqual(data, {"title": "Subject", "body": "Body", "tag": "max", "format": "text", "type": "info"})
        self.assertEqual(base64.b64decode(head["Authorization"].split()[1]).decode(), f"{USER}:{PASSWORD}")
        self.assertEqual(head["Accept"], "application/json")
        self.assertEqual(db.get("ddm_effects", selector)["attempts"], 1)
        self.assertNotIn(PASSWORD, json.dumps(job))
        self.assertNotIn(URL, json.dumps(job))
        self.assertEqual(client.binding, Apprise(net, URL, USER, "rotated-fixture-password", TAG).binding)

    def test_unsafe_urls_destination_tags_and_credential_values_are_rejected(self):
        for url in (
            "http://notify.example.invalid/notify/personal", URL + "?tag=max", URL + "#frag",
            URL + "?", URL + "#", URL + "\n", URL.replace("notify.example", "user:password@notify.example"),
            URL.replace(".invalid/", ".invalid:8000/"), URL.replace("/notify/personal", "/notify/"),
            URL.replace("/notify/personal", "/add/personal"), URL.replace("personal", "personal%2fother"),
            URL.replace(".invalid/", "..invalid/"),
        ):
            with self.subTest(case=url), self.assertRaises(Error):
                Apprise(Net(), url, USER, PASSWORD, TAG)
        for tag in ("", "all", "ALL", "max,both", "max both", "max|telegram"):
            with self.assertRaises(Error):
                Apprise(Net(), URL, USER, PASSWORD, tag)
        for host in ("https://other.invalid", "host:443", "user@host", "host/other"):
            with self.assertRaises(Error):
                Apprise(Net(), URL, USER, PASSWORD, TAG, connect_host=host)
        with self.assertRaises(Error):
            Apprise(Net(), URL, "bad:username", PASSWORD, TAG)

    def test_transport_status_and_partial_delivery_do_not_retry(self):
        cases = [
            (None, "held"), ((200, b"{}"), "held"),
            ((200, b'{"error":"bad","details":[]}'), "held"),
            ((200, b'{"error":false,"details":[]}'), "held"),
            ((200, b"bad-json"), "held"), ((302, b""), "held"), ((500, b""), "held"),
            ((424, b'{"error":"partial"}'), "held"), ((401, b""), "blocked"), ((429, b""), "blocked"),
        ]
        for result, state in cases:
            with self.subTest(result=result):
                db, net = DB(), Net()
                client = Apprise(net, URL, USER, PASSWORD, TAG)
                net.result = result
                op, row = effect(client.binding, "event", "Subject", "Body")
                db.create("ddm_effects", op, row)
                self.assertEqual(send_pending(db, client), 0)
                self.assertEqual(send_pending(db, client), 0)
                self.assertEqual(len(net.calls), 1)
                self.assertEqual(db.get("ddm_effects", op)["status"], state)

    def test_claim_recovery_binding_drift_and_time_limit(self):
        db, net = DB(), Net()
        client = Apprise(net, URL, USER, PASSWORD, TAG)
        op, row = effect(client.binding, "event", "Title", "Body")
        old, other = effect("older-binding", "event", "Title", "Body")
        queued, pending = effect(client.binding, "new", "Title", "Body")
        db.create("ddm_effects", op, row | {"status": "sending", "attempts": 1})
        db.create("ddm_effects", old, other)
        net.remaining_time = 10
        db.create("ddm_effects", queued, pending)
        self.assertEqual(send_pending(db, client), 0)
        self.assertEqual(db.get("ddm_effects", queued)["status"], "queued")
        net.remaining_time = 80
        self.assertEqual(send_pending(db, client), 1)
        self.assertEqual(len(net.calls), 1)
        self.assertEqual(db.get("ddm_effects", op)["status"], "held")
        self.assertEqual(db.get("ddm_effects", old)["status"], "blocked")

    def test_scheduled_notification_after_dns_and_inventory_only_once(self):
        db, net = seed(), Net()
        db.change("system_state", "primary", {"current_ip": OLD})
        client = Apprise(net, URL, USER, PASSWORD, TAG)
        with (
            patch("ddm.cycle.subscribers", side_effect=AssertionError),
            patch("ddm.telegramflow.send_pending", side_effect=AssertionError),
            patch("ddm.cycle.inventory.due", return_value=True),
            patch("ddm.cycle.inventory.reconcile", side_effect=lambda *a, **k: self.assertEqual(net.calls, [])),
        ):
            for slot, sent in ((8, 2), (8, 0)):
                result = do_cycle(db, net, mode="armed", timeweb_token="mock", apprise=client, slot=slot)
                self.assertEqual(result["sent"], sent)
        self.assertEqual(len(net.calls), 2)
        self.assertEqual(net.remote, net.ip)
        titles = [call[2]["title"] for call in net.calls]
        self.assertTrue(any("IPv4 изменился" in title for title in titles))
        self.assertTrue(any("подтверждена" in title for title in titles))

    def test_transport_preserves_public_tls_host_through_optional_tcp_connection(self):
        transport = Http()
        connected = []

        class FakeConn:
            sock = None

            def __init__(self, host, port, *, timeout, context):
                connected.append((host, port, context))

            def request(self, *args, **kwargs):
                self._create_connection(("notify.example.invalid", 443), 3)

            def getresponse(self):
                return SimpleNamespace(status=302, read1=lambda n: b"")

            def close(self):
                pass

        with (
            patch("ddm.net.http.client.HTTPSConnection", FakeConn),
            patch("ddm.net.socket.create_connection") as connect,
        ):
            self.assertEqual(Apprise(transport, URL, USER, PASSWORD, TAG,
                                    connect_host="internal-gateway").send("Test", "Test"), "held")
            connect.assert_called_once_with(("internal-gateway", 443), 3)
            self.assertEqual(connected[0][:2], ("notify.example.invalid", 443))
            self.assertTrue(connected[0][2].check_hostname)
            self.assertEqual(connected[0][2].verify_mode, ssl.CERT_REQUIRED)

    def test_entrypoint_explicit_switch_release_gate_and_manual_sync(self):
        env = {
            "DDM_MODE": "armed", "DDM_DATABASE_ID": "ddm-production",
            "DDM_ARM_CONFIRM": "ddm-production", "DDM_PROJECT_ID": "project",
            "DDM_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_PROJECT_ID": "project",
            "APPWRITE_FUNCTION_ID": "fn", "DDM_TRUST_APPWRITE_SCHEDULER": "1",
            "DDM_NOTIFY_CHANNEL": "telegram", "DDM_ENABLE_APPRISE": "1",
            "DDM_APPRISE_RELEASE_CONFIRM": RELEASE, "DDM_TABLES_AUTH": "ephemeral", "DDM_TIMEWEB_TOKEN": "fixture",
            "DDM_CONTROL_SECRET": "control-secret-for-tests-0123456789",
            "DDM_ENABLE_MANUAL_SYNC": "1", "DDM_MANUAL_SYNC_SECRET": "manual-secret-for-tests-0123456789",
            "DDM_APPRISE_URL": URL, "DDM_APPRISE_USER": USER, "DDM_APPRISE_PASSWORD": PASSWORD,
            "DDM_APPRISE_TAG": TAG, "DDM_TELEGRAM_BOT_TOKEN": "legacy-setting-never-used",
        }
        req = SimpleNamespace(path="/", method="POST", headers={"x-appwrite-trigger": "schedule"})
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda obj, code=200: (code, obj)))
        with (
            patch("ddm.runtime.release", return_value=RELEASE),
            patch("ddm.runtime.tables", return_value=(object(), Net())),
            patch("ddm.runtime.do_cycle", return_value={}) as cycle,
            patch("ddm.runtime.manual_sync", return_value=({}, 200)) as manual,
        ):
            code, result = cycle_main(ctx, env)
            self.assertEqual(code, 200)
            self.assertEqual(result["notifications"], "apprise")
            self.assertIsNone(cycle.call_args.kwargs["telegram"])
            self.assertIsInstance(cycle.call_args.kwargs["apprise"], Apprise)
            for changed in (
                {"DDM_APPRISE_RELEASE_CONFIRM": "b" * 64}, {"DDM_APPRISE_PASSWORD": ""},
                {"DDM_NOTIFY_CHANNEL": "none"}, {"DDM_APPRISE_TAG": "all"}, {"DDM_ENABLE_APPRISE": "0"},
            ):
                self.assertEqual(cycle_main(ctx, env | changed)[0], 503)
            self.assertEqual(cycle.call_count, 1)
            req.path, req.body_binary = "/sync", b""
            req.headers = {"x-appwrite-trigger": "http", "x-ddm-sync-secret": env["DDM_MANUAL_SYNC_SECRET"],
                           "x-ddm-request-id": "d44f6ef1-f696-4b9d-a32f-c61a8eb61d13"}
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(manual.call_args.kwargs["selection"][0], "apprise")
