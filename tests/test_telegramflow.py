import json
import ssl
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ddm.cycle import do_cycle
from ddm.net import Error, Http, telegram_forward
from ddm.runtime import cycle_main
from ddm.telegramflow import Telegram, effect, send_pending
from test_runtime import OLD, DB, HTTP, seed

TOKEN = "123456789:fictional-token-not-real-00000000"
CHAT = "778"


class Net(HTTP):
    def __init__(self):
        super().__init__()
        self.calls = []
        self.result = 200

    def request(self, method, url, *, data=None, headers=None, via=None, seconds=5):
        if not url.startswith("https://api.telegram.org/"):
            return super().request(method, url, data=data, headers=headers, via=via, seconds=seconds)
        self.calls.append((method, url, data, seconds))
        if self.result == "timeout":
            raise Error("transport")
        if self.result == 200:
            return 200, json.dumps({"ok": True, "result": {
                "message_id": 88, "chat": {"type": "private", "id": 778},
            }}).encode()
        if self.result == 201:
            return 200, b'{"ok":true,"result":{"message_id":88,"chat":{"type":"private","id":779}}}'
        return self.result, b'{"ok":false}'


class TelegramTests(unittest.TestCase):
    def test_exact_private_chat_and_no_replay_after_failure_or_unknown(self):
        for result, state in ((200, "done"), (429, "blocked"), (403, "blocked"),
                              (500, "held"), ("timeout", "held"), (201, "held")):
            db, net = DB(), Net()
            net.result = result
            sender = Telegram(net, TOKEN, CHAT)
            op, row = effect(sender.binding, "event", "Subject", "Body")
            db.create("ddm_effects", op, row)
            send_pending(db, sender)
            send_pending(db, sender)
            self.assertEqual(len(net.calls), 1)
            method, url, payload, seconds = net.calls[0]
            self.assertEqual((method, url, seconds), (
                "POST", "https://api.telegram.org/bot" + TOKEN + "/sendMessage", 5,
            ))
            self.assertEqual(payload["chat_id"], 778)
            self.assertEqual(db.get("ddm_effects", op)["status"], state)
            self.assertNotIn(TOKEN, json.dumps(row))

    def test_recovered_intent_and_changed_recipient_do_not_send(self):
        db, net = DB(), Net()
        sender = Telegram(net, TOKEN, CHAT)
        op, row = effect(sender.binding, "pending", "Subject", "Body")
        db.create("ddm_effects", op, row | {"status": "sending", "attempts": 1})
        wrong, data = effect("other-binding", "pending", "Subject", "Body")
        db.create("ddm_effects", wrong, data)
        send_pending(db, sender)
        self.assertEqual(net.calls, [])
        self.assertEqual(db.get("ddm_effects", op)["status"], "held")
        self.assertEqual(db.get("ddm_effects", wrong)["status"], "blocked")

    def test_only_telegram_alerts_ip_change_dns_success_and_dns_failure(self):
        for drift in (False, True):
            db, net = seed(), Net()
            db.change("system_state", "primary", {"current_ip": OLD})
            if drift:
                net.remote = "192.0.2.90"
            sender = Telegram(net, TOKEN, CHAT)
            with (
                patch("ddm.cycle.subscribers", side_effect=AssertionError),
                patch("ddm.emailflow.send_pending_email", side_effect=AssertionError),
            ):
                result = do_cycle(db, net, mode="armed", timeweb_token="fixture", telegram=sender, slot=8)
            self.assertEqual(result["sent"], 2)
            self.assertEqual(len(net.calls), 2)
            self.assertTrue(any("IPv4 изменился" in call[2]["text"] for call in net.calls))
            self.assertTrue(any(("требует внимания" if drift else "подтверждена") in call[2]["text"]
                                for call in net.calls))

    def test_runtime_requires_one_confirmed_private_chat_pinned_release_and_schedule(self):
        release = "a" * 64
        env = {
            "DDM_MODE": "armed", "DDM_DATABASE_ID": "ddm-production",
            "DDM_ARM_CONFIRM": "ddm-production", "DDM_PROJECT_ID": "project",
            "DDM_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_PROJECT_ID": "project",
            "APPWRITE_FUNCTION_ID": "fn", "DDM_TRUST_APPWRITE_SCHEDULER": "1",
            "DDM_NOTIFY_CHANNEL": "telegram", "DDM_ENABLE_TELEGRAM": "1",
            "DDM_TELEGRAM_RELEASE_CONFIRM": release, "DDM_TABLES_AUTH": "ephemeral",
            "DDM_TIMEWEB_TOKEN": "fixture", "DDM_CONTROL_SECRET": "z" * 32,
            "DDM_TELEGRAM_BOT_TOKEN": TOKEN, "DDM_TELEGRAM_CHAT_ID": CHAT,
            "DDM_TELEGRAM_CHAT_CONFIRM": CHAT,
        }
        req = SimpleNamespace(path="/", method="POST", headers={"x-appwrite-trigger": "schedule"})
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda obj, code=200: (code, obj)))
        with (
            patch("ddm.runtime.release", return_value=release),
            patch("ddm.runtime.tables", return_value=(object(), Net())),
            patch("ddm.runtime.do_cycle", return_value={}) as cycle,
        ):
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["telegram"].chat, int(CHAT))
            for invalid in (
                {"DDM_TELEGRAM_CHAT_CONFIRM":"123"}, {"DDM_TELEGRAM_RELEASE_CONFIRM":"b" * 64},
                {"DDM_EMAIL_TARGET_ID":"old"}, {"DDM_MAX_SEND_TOKEN":"old"}, {"DDM_ENABLE_TELEGRAM":"0"},
                {"DDM_DATABASE_ID":"other-staging", "DDM_ARM_CONFIRM":"other-staging"},
            ):
                self.assertEqual(cycle_main(ctx, env | invalid)[0], 503)
            self.assertEqual(cycle.call_count, 1)
            req.headers = {"x-appwrite-trigger": "http", "x-ddm-control-secret": "z" * 32}
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["mode"], "dry-run")
            self.assertIsNone(cycle.call_args.kwargs["telegram"])

    def test_forward_keeps_verifying_telegram_host_and_has_no_direct_fallback(self):
        public_url = "https://api.telegram.org/bot" + TOKEN + "/sendMessage"
        transport = Http()
        connected = []

        class FakeConn:
            sock = None

            def __init__(self, host, port, *, timeout, context):
                connected.append((host, port, context))

            def request(self, *args, **kwargs):
                self._create_connection(("api.telegram.org", 443), 3)

            def getresponse(self):
                return SimpleNamespace(status=302, read1=lambda n: b"")

            def close(self):
                pass

        with (
            patch("ddm.net.http.client.HTTPSConnection", FakeConn),
            patch("ddm.net.socket.create_connection") as connect,
        ):
            self.assertEqual(transport.request(
                "POST", public_url, telegram_tunnel=("10.253.234.248", 8443),
            ), (302, b""))
            connect.assert_called_once_with(("10.253.234.248", 8443), 3)
            self.assertEqual(connected[0][:2], ("api.telegram.org", 443))
            self.assertTrue(connected[0][2].check_hostname)
            self.assertEqual(connected[0][2].verify_mode, ssl.CERT_REQUIRED)
            connect.reset_mock(side_effect=True)
            connect.side_effect = TimeoutError()
            with self.assertRaises(Error):
                transport.request("POST", public_url, telegram_tunnel=("10.253.234.248",8443))
            connect.assert_called_once_with(("10.253.234.248", 8443), 3)
            self.assertEqual(len(connected), 2)
            for url, method, kwargs in (
                (public_url.replace("api.telegram.org", "api.timeweb.cloud"), "POST", {}),
                (public_url, "GET", {}), (public_url, "POST", {"via":"10.253.234.249"}),
                (public_url, "POST", {"headers":{"Host":"appwrite.example"}}),
                (public_url + "?x=y", "POST", {}),
            ):
                with self.assertRaises(Error):
                    transport.request(method, url, telegram_tunnel=("10.253.234.248",8443), **kwargs)
            self.assertEqual(len(connected),2)

    def test_forward_rejects_non_private_literal_ports_and_half_configuration(self):
        for host, port in (
            ("127.0.0.1",8443), ("8.8.8.8",443), ("169.254.1.1",443), ("100.64.1.1",443),
            ("forward.local",443), ("10.253.234.001",443), ("10.253.234.249",True),
            ("10.253.234.249",65536), ("10.253.234.249",0), ("10.253.234.249","443"),
        ):
            with self.assertRaises(Error):
                telegram_forward(host,port)
        for host, port in (("10.253.234.248",None),(None,"8443"),("10.253.234.248"," 8443")):
            with self.assertRaises(Error):
                Telegram(Net(), TOKEN, CHAT, tunnel_host=host,tunnel_port=port)
        sender=Telegram(Net(),TOKEN,CHAT,tunnel_host="10.253.234.248",tunnel_port="8443")
        with patch.object(sender.http, "request", return_value=(503,b"")) as outbound:
            self.assertEqual(sender.send("fixture"),"held")
            assert outbound.call_args.kwargs["telegram_tunnel"]==("10.253.234.248",8443)

    def test_bad_ids_and_unsafe_token_fail_before_network(self):
        for chat in ("-1234", "@arbitrary", "0", "9999999999999999"):
            with self.assertRaises(Error):
                Telegram(Net(), TOKEN, chat)
        with self.assertRaises(Error):
            Telegram(Net(), TOKEN + "/arbitrary", CHAT)
