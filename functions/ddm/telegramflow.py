"""Private one-recipient Telegram delivery; no polling or ambiguous retries."""
from __future__ import annotations

import json
import re

from .net import TELEGRAM_HOST, Error, key, telegram_forward
from .state import equal, now_text, status

TOKEN = re.compile(r"[0-9]{6,16}:[A-Za-z0-9_-]{20,128}")
CHAT = re.compile(r"[1-9][0-9]{0,15}")


class Telegram:
    def __init__(self, http, token, chat, *, tunnel_host=None, tunnel_port=None):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise Error("invalid Telegram credential")
        if not isinstance(chat, str) or not CHAT.fullmatch(chat) or int(chat) >= 2**52:
            raise Error("invalid private Telegram chat")
        self.tunnel = None
        if tunnel_host is not None or tunnel_port is not None:
            if not isinstance(tunnel_port, str) or not re.fullmatch(r"[1-9][0-9]{0,4}", tunnel_port):
                raise Error("invalid Telegram TCP forward port")
            self.tunnel = telegram_forward(tunnel_host, int(tunnel_port))
        self.http, self.token, self.chat = http, token, int(chat)
        self.binding = key("telegram-dialog", token.split(":", 1)[0], chat)

    def send(self, text):
        try:
            code, raw = self.http.request(
                "POST", f"https://{TELEGRAM_HOST}/bot{self.token}/sendMessage",
                data={"chat_id": self.chat, "text": text, "link_preview_options": {"is_disabled": True}},
                seconds=5, **({"telegram_tunnel": self.tunnel} if self.tunnel else {}),
            )
            obj = json.loads(raw)
            if code == 200 and obj["ok"] is True:
                result = obj["result"]
                if (
                    type(result["message_id"]) is int and result["message_id"] > 0
                    and result["chat"]["id"] == self.chat and result["chat"]["type"] == "private"
                ):
                    return "done"
            if code in {400, 401, 403, 404, 429} and obj.get("ok") is False:
                return "blocked"
        except (Error, OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError):
            pass
        return "held"


def effect(binding, event, subject, text):
    return key("telegram-notice", event, binding), {
        "kind": "telegram", "record_key": binding, "status": "queued",
        "payload": json.dumps({"text": f"{subject}\n\n{text}"[:4000]}, ensure_ascii=False),
        "attempts": 0, "updated_at": now_text(),
    }


def send_pending(db, telegram):
    selectors = (equal("kind", "telegram"), equal("status", "queued", "sending"))
    sent = 0
    for n, job in enumerate(db.rows("ddm_effects", selectors, cap=1000)):
        if n >= 15 or telegram.http.remaining() < 7:
            break
        op = job["$id"]
        if job["status"] == "sending":
            status(db, op, "held")
            continue
        try:
            payload = json.loads(job["payload"])
            text = payload["text"]
            if (
                job["record_key"] != telegram.binding or job.get("attempts") != 0
                or set(payload) != {"text"} or not isinstance(text, str) or not 1 <= len(text) <= 4000
            ):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            status(db, op, "blocked")
            continue
        status(db, op, "sending", attempts=1)
        result = telegram.send(text)
        status(db, op, result)
        sent += int(result == "done")
    return sent
