"""MAX webhook contract and durable outbound queue; webhook never receives a send token."""
from __future__ import annotations

import hmac
import json
import re
import time
from urllib.parse import urlencode

from .net import MAX_HOST, Error, key
from .state import equal, now_text, singleton, status

SUBSCRIBE = "Подписка на уведомления об изменениях IP включена."
UNSUBSCRIBE = "Подписка на уведомления об изменениях IP отключена."
HELP = "Команды: /start или /subscribe, /stop или /unsubscribe, /help."
MAX_ORIGIN = "https://" + MAX_HOST
MAX_UPDATE_BYTES = 16_384


def user_id(raw) -> str:
    if type(raw) is not int or not 1 <= raw < 2**63:
        raise ValueError("invalid MAX user")
    return str(raw)


def update_result(payload: dict, expected_bot: str, now_ms: int):
    tick = payload.get("timestamp")
    if type(tick) is not int or not now_ms - 86_400_000 <= tick <= now_ms + 120_000:
        raise ValueError("invalid MAX timestamp")
    kind = payload.get("update_type")
    chat = payload.get("chat_id")
    if kind in {"bot_started", "bot_stopped"}:
        actor = payload.get("user")
        action = "start" if kind == "bot_started" else "stopped"
        message_id = None
    elif kind == "message_created":
        message = payload.get("message")
        if not isinstance(message, dict):
            raise ValueError("invalid MAX message")
        recipient = message.get("recipient")
        if not isinstance(recipient, dict) or recipient.get("chat_type") != "dialog":
            return None
        if recipient.get("user_id") is not None and user_id(recipient["user_id"]) != expected_bot:
            return None
        chat = recipient.get("chat_id")
        actor = message.get("sender")
        body = message.get("body")
        if not isinstance(body, dict) or not isinstance(body.get("text"), str):
            return None
        text = body["text"].strip()
        command = text.split(maxsplit=1)[0].lower() if text else ""
        action = {
            "/start": "start", "/subscribe": "start",
            "/stop": "stop", "/unsubscribe": "stop", "/help": "help",
        }.get(command)
        if action is None:
            return None
        message_id = body.get("mid")
        if not isinstance(message_id, str) or not 1 <= len(message_id) <= 256:
            raise ValueError("missing MAX message identity")
    else:
        return None
    if not isinstance(actor, dict) or actor.get("is_bot") is True:
        return None
    actor_id = user_id(actor.get("user_id"))
    if actor_id == expected_bot:
        return None
    caller = actor.get("username")
    username = caller[:64] if isinstance(caller, str) and caller else None
    if chat is not None and (type(chat) is not int or not -(2**63) <= chat < 2**63):
        raise ValueError("invalid MAX chat")
    # MAX message IDs are unique. Lifecycle has no ID; hash stable actor/chat/time/action.
    identity = key("max-inbox", kind, actor_id, message_id or [chat, tick])
    return identity, actor_id, username, action, tick


def max_payload(uid: str, text: str, *, reply=False, cursor=None):
    return json.dumps({
        "user_id": uid, "text": text, "reply": reply, "cursor": cursor,
    }, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def ingest(db, event) -> str:
    event_id, actor, username, action, tick = event
    with singleton(db, "max-webhook"):
        if db.get("ddm_inbox", event_id):
            return "duplicate"
        tx = db.begin()
        committed = False
        try:
            cursor = db.get("ddm_max_cursor", "max-" + actor, tx)
            old = int(cursor["watermark"]) if cursor else -1
            old_action = cursor["action"] if cursor else None
            # At equal timestamp deactivation wins. /help cannot alter the watermark.
            stale = tick < old or (
                tick == old and (action == old_action or old_action in {"stop", "stopped"})
            )
            state = "stale" if stale else "accepted"
            db.create("ddm_inbox", event_id, {
                "user_id": actor, "action": action, "event_at": str(tick), "status": state,
                "received_at": now_text(),
            }, tx)
            if not stale and action != "help":
                old_sub = db.get("max_subscribers", "max-" + actor, tx)
                if old_sub or action == "start":
                    data = {
                        "user_id": actor, "is_active": action == "start", "updated_at": now_text(),
                    }
                    if username is not None:
                        data["username"] = username
                    if not old_sub:
                        data["subscribed_at"] = now_text()
                    db.change("max_subscribers", "max-" + actor, data, tx, upsert=True)
                db.change("ddm_max_cursor", "max-" + actor, {
                    "watermark": str(tick), "action": action, "event_key": event_id,
                }, tx, upsert=True)
            if not stale and action != "stopped":
                text = {"start": SUBSCRIBE, "stop": UNSUBSCRIBE, "help": HELP}[action]
                db.create("ddm_effects", key("max-reply", event_id), {
                    "kind": "max", "record_key": actor, "status": "queued",
                    "payload": max_payload(
                        actor, text, reply=True, cursor=event_id if action != "help" else None,
                    ),
                    "attempts": 0, "updated_at": now_text(),
                }, tx)
            committed = True
            db.finish(tx, "commit")
            return state
        except Error:
            if committed:
                if db.get("ddm_inbox", event_id):
                    return "duplicate"
                raise
            try:
                db.finish(tx, "rollback")
            except Error:
                pass
            raise


def handle_webhook(
    db, method: str, path: str, headers: dict, raw: bytes, *,
    secret: str, bot_id: str, now_ms: int | None = None,
) -> tuple[int, dict]:
    if method != "POST" or path != "/":
        return 404, {"status": "not-found"}
    supplied = next((v for k, v in headers.items() if k.lower() == "x-max-bot-api-secret"), None)
    if (
        not isinstance(supplied, str) or len(supplied) > 256 or not isinstance(secret, str)
        or not 32 <= len(secret) <= 256 or not hmac.compare_digest(supplied.encode(), secret.encode())
    ):
        return 401, {"status": "unauthorized"}
    if not isinstance(raw, bytes) or len(raw) > MAX_UPDATE_BYTES:
        return 413, {"status": "request-too-large"}
    mime = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    if not isinstance(mime, str) or mime.split(";")[0].strip().lower() != "application/json":
        return 415, {"status": "unsupported-body"}
    try:
        if not re.fullmatch(r"[1-9][0-9]{0,18}", bot_id):
            raise Error("MAX bot identity missing")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise TypeError("expected update object")
        event = update_result(payload, bot_id, now_ms if now_ms is not None else time.time_ns() // 1_000_000)
        if event is None:
            return 200, {"status": "ignored"}
        return 200, {"status": ingest(db, event)}
    except (ValueError, TypeError, UnicodeError):
        return 400, {"status": "invalid-update"}
    except Error:
        return 503, {"status": "retry"}


def send_pending(db, http, token: str, *, cap=15):
    """Single scheduler owns delivery. Only confirmed rejection 429 is retried."""
    if not token:
        raise Error("MAX send token missing")
    sent = 0
    jobs = db.rows("ddm_effects", (equal("kind", "max"), equal("status", "queued", "sending")), cap=1000)
    for count, job in enumerate(jobs):
        if count >= cap or http.remaining() < 7:
            break
        op_id = job["$id"]
        if job["status"] == "sending":
            status(db, op_id, "held")
            continue
        data = json.loads(job["payload"])
        uid = data["user_id"]
        if not isinstance(uid, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", uid):
            status(db, op_id, "blocked")
            continue
        if data.get("cursor"):
            cursor = db.get("ddm_max_cursor", "max-" + uid)
            if not cursor or cursor.get("event_key") != data["cursor"]:
                status(db, op_id, "stale")
                continue
        if not data["reply"]:
            sub = db.get("max_subscribers", "max-" + uid)
            if not sub or sub.get("is_active") is not True:
                status(db, op_id, "stale")
                continue
        attempts = job["attempts"] + 1
        status(db, op_id, "sending", attempts=attempts)
        try:
            code, _ = http.request(
                "POST", MAX_ORIGIN + "/messages?" + urlencode({"user_id": uid}),
                headers={"Authorization": token}, data={"text": data["text"]}, seconds=5,
            )
        except Error:
            status(db, op_id, "held")
            continue
        if code == 200:
            status(db, op_id, "done")
            sent += 1
        elif code == 429:
            status(db, op_id, "queued" if attempts < 3 else "blocked")
        elif code in {400, 401, 403, 404}:
            status(db, op_id, "blocked")
        else:
            status(db, op_id, "held")
    return sent
