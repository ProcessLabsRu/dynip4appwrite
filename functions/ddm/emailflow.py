"""One fixed private Appwrite Messaging email target, with durable create/readback."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime, timedelta

from .net import ID, Error, key
from .state import equal, now_text, status

ACCEPTED_WINDOW = timedelta(minutes=30)
PREFIX = "ddm-"
EMAIL_PRODUCTION_DB = "ddm-production"
DIGEST = re.compile(r"[a-f0-9]{64}")


def target_fingerprint(row):
    if not isinstance(row, dict):
        raise Error("unverified Appwrite target identity")
    fields = [row.get(k) for k in ("$id", "userId", "providerId", "identifier", "$createdAt", "$updatedAt")]
    if (
        row.get("providerType") != "email" or row.get("expired") is not False
        or not all(isinstance(s, str) and s for s in fields)
        or not all(ID.fullmatch(s) for s in fields[:3])
        or fields[3].count("@") != 1 or len(fields[3]) > 320
    ):
        raise Error("unverified Appwrite target identity")
    try:
        if any(datetime.fromisoformat(s).tzinfo is None for s in fields[-2:]):
            raise ValueError
    except ValueError:
        raise Error("unverified Appwrite target revision") from None
    data = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def preflight_draft(project, target, release, target_sha):
    if not (
        isinstance(project, str) and ID.fullmatch(project)
        and isinstance(target, str) and ID.fullmatch(target)
        and isinstance(release, str) and DIGEST.fullmatch(release)
        and isinstance(target_sha, str) and DIGEST.fullmatch(target_sha)
    ):
        raise Error("exact email preflight identity is required")
    binding = key("production-email-preflight-v2", project, EMAIL_PRODUCTION_DB, target, release, target_sha)
    return {
        "messageId": "ddm-pre-" + binding[:28], "subject": "DDM: private email target preflight",
        "content": "DDM target + production database + verified release binding " + binding,
        "targets": [target], "users": [], "topics": [], "emails": [],
        "cc": [], "bcc": [], "attachments": [], "draft": True, "html": False,
    }


def effect(target, event_id, subject, text):
    if not isinstance(target, str) or not ID.fullmatch(target):
        raise Error("exact Appwrite email target is required")
    if (
        not isinstance(subject, str) or not 1 <= len(subject) <= 180
        or "\r" in subject or "\n" in subject or not isinstance(text, str) or not 1 <= len(text) <= 4000
    ):
        raise Error("invalid fixed email notice")
    return key("ddm-email", event_id, target), {
        "kind": "email", "record_key": target, "status": "queued",
        "payload": json.dumps({"target": target, "subject": subject, "content": text},
                              ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        "attempts": 0, "updated_at": now_text(),
    }


def message_id(op_id):
    return PREFIX + key("appwrite-email-message", op_id)[:32]


class Messaging:
    def __init__(self, db, target):
        if not isinstance(target, str) or not ID.fullmatch(target):
            raise Error("exact Appwrite email target is required")
        self.target, self.db = target, db
        self.approved = None

    def request(self, method, route, payload=None):
        db = self.db
        return db.http.request(
            method, db.base + "/messaging/messages/" + route,
            headers=db.headers, via=db.via, data=payload, seconds=5,
        )

    def get(self, identity):
        code, raw = self.request("GET", identity)
        if code == 404:
            return None
        if code != 200:
            raise Error("Appwrite email read-back unavailable", code)
        try:
            row = json.loads(raw)
        except (ValueError, UnicodeError):
            raise Error("Appwrite email read-back invalid") from None
        if not isinstance(row, dict):
            raise Error("Appwrite email read-back invalid")
        return row

    def create(self, identity, payload):
        if self.approved is None:
            raise Error("email target preflight not verified")
        draft, fingerprint = self.approved
        self._verify_target(draft["messageId"], fingerprint)
        code, _ = self.request("POST", "email", {
            "messageId": identity, "subject": payload["subject"], "content": payload["content"],
            "targets": [self.target], "users": [], "topics": [], "emails": [],
            "cc": [], "bcc": [], "attachments": [], "draft": False, "html": False,
        })
        return code

    def _matches(self, row, identity, payload):
        meta = row.get("data")
        return (
            row.get("$id") == identity and row.get("providerType") == "email"
            and row.get("targets") == [self.target] and row.get("users") == [] and row.get("topics") == []
            and isinstance(meta, dict) and meta.get("subject") == payload["subject"]
            and meta.get("content") == payload["content"] and meta.get("html") is False
            and all(meta.get(k, []) == [] for k in ("cc", "bcc", "emails", "attachments"))
            and row.get("scheduledAt") in (None, "")
        )

    def _verify_target(self, identity, expected):
        status, raw = self.request("GET", f"{identity}/targets")
        if status != 200:
            raise Error("Appwrite target read-back unavailable", status)
        try:
            result = json.loads(raw)
            targets = result["targets"]
            if result["total"] != 1 or not isinstance(targets, list) or len(targets) != 1:
                raise ValueError
            row = targets[0]
            if row["$id"] != self.target or not hmac.compare_digest(target_fingerprint(row), expected):
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise Error("approved Appwrite target changed") from None

    def verify_preflight(self, project, release, target_sha):
        self.approved = None
        draft = preflight_draft(project, self.target, release, target_sha)
        row = self.get(draft["messageId"])
        if (
            row is None or row.get("status") != "draft"
            or row.get("deliveredTotal") not in (0, None) or row.get("deliveryErrors")
            or not self._matches(row, draft["messageId"], draft)
        ):
            raise Error("approved private email target preflight is absent or does not match")
        self._verify_target(draft["messageId"], target_sha)
        self.approved = (draft, target_sha)

    def matched_state(self, row, identity, payload):
        if not self._matches(row, identity, payload):
            return "held"
        if row.get("status") == "sent":
            return "done" if row.get("deliveredTotal") == 1 and not row.get("deliveryErrors") else "held"
        if row.get("status") == "failed":
            return "blocked"
        if row.get("status") == "processing":
            return "accepted"
        return "held"


def _stale(job, now):
    try:
        stamp = datetime.fromisoformat(job["updated_at"])
        return not stamp.tzinfo or now - stamp >= ACCEPTED_WINDOW
    except (ValueError, KeyError, TypeError):
        return True


def send_pending_email(db, messaging, *, cap=15, now=None):
    """Only a never-attempted record can create a message; uncertain requests do GET only."""
    now = datetime.now(UTC) if now is None else now
    noticed = 0
    filters = (equal("kind", "email"), equal("status", "queued", "sending", "accepted", "held"))
    for number, job in enumerate(db.rows("ddm_effects", filters, cap=1000)):
        if number >= cap or db.http.remaining() < 7:
            break
        op_id, before = job["$id"], job["status"]
        try:
            payload = json.loads(job["payload"])
            if (
                job.get("record_key") != messaging.target or payload.get("target") != messaging.target
                or set(payload) != {"target", "subject", "content"}
            ):
                raise ValueError
            # Reuse the same bounded validation for journal payloads at dispatch.
            effect(messaging.target, "validate", payload["subject"], payload["content"])
        except (ValueError, TypeError, KeyError, AttributeError, Error):
            status(db, op_id, "blocked")
            continue
        identity = message_id(op_id)
        code = None
        try:
            found = messaging.get(identity)
        except Error:
            continue
        if found is None and before == "queued" and job.get("attempts") == 0:
            if db.http.remaining() < 12:
                break
            status(db, op_id, "sending", attempts=1)
            before = "sending"
            try:
                code = messaging.create(identity, payload)
            except Error:
                pass
            try:
                found = messaging.get(identity)
            except Error:
                found = None
        if found is None:
            result = "blocked" if code in {400, 401, 403, 422} else "held"
        else:
            result = messaging.matched_state(found, identity, payload)
            if result == "accepted" and (
                (before == "accepted" and _stale(job, now)) or before == "held"
            ):
                result = "held"
        if result != before:
            status(db, op_id, result)
        if result == "done":
            noticed += 1
    return noticed
