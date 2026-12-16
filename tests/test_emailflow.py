import json
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from ddm.cycle import do_cycle
from ddm.emailflow import (
    EMAIL_PRODUCTION_DB,
    Messaging,
    effect,
    message_id,
    preflight_draft,
    send_pending_email,
    target_fingerprint,
)
from ddm.net import Error
from ddm.runtime import cycle_main
from test_runtime import NEW, OLD, DB, HTTP, seed

TARGET = "roman-private-fixture"
RELEASE = "a" * 64
TARGET_DATA = {
    "$id": TARGET, "identifier": "fixture@example.invalid", "providerId": "fixture-smtp",
    "userId": "fixture-roman", "providerType": "email", "expired": False,
    "$createdAt": "2026-01-01T12:00:00+00:00", "$updatedAt": "2026-01-02T12:00:00+00:00",
}
TARGET_SHA = target_fingerprint(TARGET_DATA)


class Network(HTTP):
    def __init__(self):
        super().__init__()
        self.inbox = {}
        self.posts = []
        self.post_response = "processing"
        self.bad_get = False
        self.targets = [TARGET_DATA.copy()]

    def request(self, method, url, *, data=None, headers=None, via=None, seconds=5):
        if "/messaging/messages/" not in url:
            return super().request(method, url, data=data, headers=headers, via=via, seconds=seconds)
        assert headers == {"X-Appwrite-Project": "fixture", "X-Appwrite-Key": "ephemeral-synthetic"}
        assert via == "192.0.2.1"
        if method == "GET":
            if self.bad_get:
                raise Error("transport")
            identity = url.rsplit("/", 2)[1]
            if url.endswith("/targets") and identity in self.inbox:
                return 200, json.dumps({"targets": self.targets, "total": len(self.targets)}).encode()
            item = self.inbox.get(url.rsplit("/", 1)[1])
            return (200, json.dumps(item).encode()) if item else (404, b"")
        assert method == "POST" and url.endswith("/email")
        self.posts.append(data.copy())
        if self.post_response == "timeout-missing":
            raise Error("transport")
        assert data["targets"] == [TARGET]
        assert not any(data[k] for k in ("topics", "users", "cc", "bcc", "emails", "attachments"))
        assert data["draft"] is False and data["html"] is False
        identity = data["messageId"]
        self.inbox[identity] = {
            "$id": identity, "targets": data["targets"], "users": [], "topics": [],
            "providerType": "email", "status": "processing", "data": {
                k: data[k] for k in ("subject", "content", "html", "cc", "bcc", "emails", "attachments")
            },
        }
        if self.post_response == "500-saved":
            return 500, b""
        if self.post_response == "sent":
            self.mark(identity, True)
        return 201, b"{}"

    def mark(self, identity, ok):
        self.inbox[identity].update(
            status="sent" if ok else "failed", deliveredTotal=1 if ok else 0,
            deliveryErrors=[] if ok else ["not exposed"],
        )


def wires(db=None, *, preflight=True):
    if db is None:
        db = DB()
    net = Network()
    db.base = "https://appwrite.fixture/v1"
    db.via = "192.0.2.1"
    db.headers = {"X-Appwrite-Project": "fixture", "X-Appwrite-Key": "ephemeral-synthetic"}
    db.http = net
    messaging = Messaging(db, TARGET)
    if preflight:
        add_proof(net)
        messaging.verify_preflight("fixture", RELEASE, TARGET_SHA)
    return db, net, messaging


def add_proof(net):
    proof = preflight_draft("fixture", TARGET, RELEASE, TARGET_SHA)
    net.inbox[proof["messageId"]] = {
        "$id": proof["messageId"], "providerType": "email", "status": "draft",
        "targets": [TARGET], "users": [], "topics": [], "deliveredTotal": 0,
        "data": {"subject": proof["subject"], "content": proof["content"], "html": False},
    }
    return proof


def queue(db, title="Private IP alert", content="Frozen email body"):
    identity, payload = effect(TARGET, "fixture-event", title, content)
    db.create("ddm_effects", identity, payload)
    return identity


class Email(unittest.TestCase):
    def test_create_once_accepted_then_sent(self):
        db, net, messaging = wires()
        op = queue(db)
        self.assertEqual(send_pending_email(db, messaging), 0)
        self.assertEqual(db.get("ddm_effects", op)["status"], "accepted")
        self.assertEqual(net.posts[0]["messageId"], message_id(op))
        self.assertEqual(len(net.posts[0]["messageId"]), 36)
        self.assertEqual(send_pending_email(db, messaging), 0)
        net.mark(message_id(op), True)
        self.assertEqual(send_pending_email(db, messaging), 1)
        self.assertEqual(db.get("ddm_effects", op)["status"], "done")
        self.assertEqual(send_pending_email(db, messaging), 0)
        self.assertEqual(len(net.posts), 1)

    def test_500_with_saved_effect_recovers_by_get(self):
        db, net, messaging = wires()
        op = queue(db)
        net.post_response = "500-saved"
        self.assertEqual(send_pending_email(db, messaging), 0)
        self.assertEqual(db.get("ddm_effects", op)["status"], "accepted")
        net.mark(message_id(op), False)
        send_pending_email(db, messaging)
        self.assertEqual(db.get("ddm_effects", op)["status"], "blocked")
        self.assertEqual(len(net.posts), 1)

    def test_uncertain_missing_never_reposts(self):
        db, net, messaging = wires()
        op = queue(db)
        net.post_response = "timeout-missing"
        send_pending_email(db, messaging)
        self.assertEqual(db.get("ddm_effects", op)["status"], "held")
        for _ in range(3):
            send_pending_email(db, messaging)
        self.assertEqual(len(net.posts), 1)

    def test_drift_or_read_error_fail_closed(self):
        db, net, messaging = wires()
        op = queue(db)
        net.bad_get = True
        send_pending_email(db, messaging)
        self.assertEqual(db.get("ddm_effects", op)["status"], "queued")
        net.bad_get = False
        net.inbox[message_id(op)] = {"$id": message_id(op), "targets": ["other"]}
        send_pending_email(db, messaging)
        self.assertEqual(db.get("ddm_effects", op)["status"], "held")
        self.assertEqual(net.posts, [])

    def test_stalled_appwrite_acceptance_held_but_later_sent_can_reconcile(self):
        db, net, messaging = wires()
        op = queue(db)
        send_pending_email(db, messaging)
        far = datetime.now(UTC) + timedelta(hours=1)
        send_pending_email(db, messaging, now=far)
        self.assertEqual(db.get("ddm_effects", op)["status"], "held")
        net.mark(message_id(op), True)
        self.assertEqual(send_pending_email(db, messaging, now=far), 1)
        self.assertEqual(len(net.posts), 1)

    def test_full_cycle_email_only_for_ip_change_and_dns_only(self):
        for changed in (True, False):
            db, net, messaging = wires(seed())
            if changed:
                db.change("system_state", "primary", {"current_ip": OLD})
            net.post_response = "sent"
            for _ in range(2):
                result = do_cycle(db, net, mode="armed", timeweb_token="fake-timeweb",
                                  email_messaging=messaging, slot=1)
            self.assertEqual(result["outcome"], "ALREADY_CHECKED")
            self.assertEqual(len(net.posts), 2 if changed else 1)
            self.assertEqual(db.get("dns_records", "tw-record-13")["value"], NEW)
            self.assertFalse(any("max.ru" in url for _, url in net.methods))

    def test_probe_failure_bucket_and_dns_drift_alert(self):
        db, net, messaging = wires(seed())
        net.remote = "198.51.100.10"
        net.post_response = "sent"
        do_cycle(db, net, mode="armed", timeweb_token="fake-timeweb", email_messaging=messaging, slot=8)
        self.assertTrue(any("требует внимания" in p["subject"] for p in net.posts))
        self.assertFalse(any(method == "PATCH" for method, _ in net.methods))
        net.ip = "not ip"
        for slot in (9, 10):
            # Other providers are entirely synthetic in this case.
            with patch("ddm.cycle.probe", return_value=(None, None)):
                do_cycle(db, net, mode="armed", timeweb_token="fake-timeweb",
                         email_messaging=messaging, slot=slot)
        self.assertEqual(sum("не определён" in p["subject"] for p in net.posts), 1)

    def test_preflight_is_release_target_bound_and_non_sending(self):
        _, net, messaging = wires(preflight=False)
        proof = preflight_draft("fixture", TARGET, RELEASE, TARGET_SHA)
        self.assertTrue(proof["draft"])
        self.assertEqual(len(proof["messageId"]), 36)
        self.assertEqual(proof["targets"], [TARGET])
        self.assertEqual(proof["emails"], [])
        self.assertNotEqual(proof["messageId"],
                            preflight_draft("fixture", TARGET, "b" * 64, TARGET_SHA)["messageId"])
        with self.assertRaises(Error):
            messaging.verify_preflight("fixture", RELEASE, TARGET_SHA)
        add_proof(net)
        messaging.verify_preflight("fixture", RELEASE, TARGET_SHA)
        net.inbox[proof["messageId"]]["status"] = "processing"
        with self.assertRaises(Error):
            messaging.verify_preflight("fixture", RELEASE, TARGET_SHA)
        self.assertEqual(net.posts, [])

    def test_target_deleted_repointed_expired_edited_multiple_or_provider_drift(self):
        for changed in (
            [],
            [TARGET_DATA, TARGET_DATA],
            [TARGET_DATA | {"identifier": "unexpected@example.invalid"}],
            [TARGET_DATA | {"providerId": "another-smtp"}],
            [TARGET_DATA | {"providerId": ""}],
            [TARGET_DATA | {"userId": "another-user"}],
            [TARGET_DATA | {"$updatedAt": "2026-01-03T12:00:00+00:00"}],
            [TARGET_DATA | {"expired": True}],
        ):
            with self.subTest(targets=len(changed)):
                db, net, messaging = wires()
                op = queue(db)
                net.targets = changed
                with self.assertRaises(Error):
                    messaging.verify_preflight("fixture", RELEASE, TARGET_SHA)
                self.assertEqual(net.posts, [])
                self.assertEqual(db.get("ddm_effects", op)["status"], "queued")
                # Verify again while approved, then race the target before send.
                net.targets = [TARGET_DATA]
                messaging.verify_preflight("fixture", RELEASE, TARGET_SHA)
                net.targets = changed
                send_pending_email(db, messaging)
                self.assertEqual(net.posts, [])
                self.assertEqual(db.get("ddm_effects", op)["status"], "held")

    def test_runtime_accepts_only_explicit_email_and_refuses_mixed_max_secret(self):
        env = {
            "DDM_MODE": "armed", "DDM_ARM_CONFIRM": EMAIL_PRODUCTION_DB,
            "DDM_DATABASE_ID": EMAIL_PRODUCTION_DB, "DDM_ENABLE_EMAIL": "1",
            "DDM_EMAIL_RELEASE_CONFIRM": RELEASE, "DDM_EMAIL_TARGET_SHA256": TARGET_SHA,
            "DDM_PROJECT_ID": "project", "APPWRITE_FUNCTION_PROJECT_ID": "project",
            "DDM_FUNCTION_ID": "fn", "APPWRITE_FUNCTION_ID": "fn",
            "DDM_TRUST_APPWRITE_SCHEDULER": "1", "DDM_TIMEWEB_TOKEN": "synthetic",
            "DDM_NOTIFY_CHANNEL": "email", "DDM_TABLES_AUTH": "ephemeral",
            "DDM_EMAIL_TARGET_ID": TARGET, "DDM_EMAIL_TARGET_CONFIRM": TARGET,
        }
        req = SimpleNamespace(path="/", method="POST", headers={"x-appwrite-trigger": "schedule"})
        ctx = SimpleNamespace(req=req, res=SimpleNamespace(json=lambda obj, code=200: (code, obj)))
        db, http, _ = wires()
        db.database = EMAIL_PRODUCTION_DB
        with (
            patch("ddm.runtime.release", return_value="a" * 64),
            patch("ddm.runtime.tables", return_value=(db, http)),
            patch("ddm.runtime.Messaging.verify_preflight") as preflight,
            patch("ddm.runtime.do_cycle", return_value={}) as cycle,
        ):
            self.assertEqual(cycle_main(ctx, env)[0], 200)
            self.assertEqual(cycle.call_args.kwargs["email_messaging"].target, TARGET)
            self.assertIsNone(cycle.call_args.kwargs["max_token"])
            self.assertEqual(cycle_main(ctx, env | {"DDM_MAX_SEND_TOKEN": "old-token"})[0], 503)
            self.assertEqual(cycle_main(ctx, env | {"DDM_EMAIL_TARGET_CONFIRM": "other"})[0], 503)
            self.assertEqual(cycle_main(ctx, env | {"DDM_ENABLE_EMAIL": "0"})[0], 503)
            self.assertEqual(cycle_main(ctx, env | {"DDM_EMAIL_RELEASE_CONFIRM": "b" * 64})[0], 503)
            self.assertEqual(cycle_main(ctx, env | {
                "DDM_DATABASE_ID": "ddm-aabbccddee11-staging",
                "DDM_ARM_CONFIRM": "ddm-aabbccddee11-staging",
            })[0], 503)
            preflight.assert_called_once_with("project", RELEASE, TARGET_SHA)
            self.assertEqual(cycle.call_count, 1)
