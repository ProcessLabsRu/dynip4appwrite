"""One fixed Apprise configuration/tag; never replay an uncertain send."""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlsplit

from .net import Error, key
from .state import equal, now_text, status

_NAME = re.compile(r"[A-Za-z0-9._@-]{1,128}")
_TAG = re.compile(r"[A-Za-z0-9_-]{1,64}")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_PATH = re.compile(r"/notify/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}/?")
_TIMEOUT = 8


def _host(host):
    return bool(isinstance(host, str) and _HOST.fullmatch(host) and ".." not in host)


class Apprise:
    def __init__(self, http, url, user, password, tag, *, connect_host=None):
        try:
            if not isinstance(url, str) or not url.isascii() or not 1 <= len(url) <= 512:
                raise ValueError
            parts = urlsplit(url)
            if (
                parts.scheme != "https" or not _host(parts.hostname) or parts.port not in (None, 443)
                or parts.netloc not in {parts.hostname, parts.hostname + ":443"}
                or parts.query or parts.fragment or parts.geturl() != url or not _PATH.fullmatch(parts.path)
            ):
                raise ValueError
        except ValueError:
            raise Error("invalid Apprise notification endpoint") from None
        if not isinstance(user, str) or not _NAME.fullmatch(user):
            raise Error("invalid Apprise sender name")
        if not isinstance(password, str) or not re.fullmatch(r"[!-~]{16,256}", password):
            raise Error("invalid Apprise sender credential")
        if not isinstance(tag, str) or not _TAG.fullmatch(tag) or tag.lower() == "all":
            raise Error("invalid Apprise notification tag")
        if connect_host is not None and not _host(connect_host):
            raise Error("invalid Apprise connection host")
        self.http, self.url, self.tag, self.connect_host = http, url, tag, connect_host
        self._authorization = "Basic " + base64.b64encode(f"{user}:{password}".encode("ascii")).decode("ascii")
        # A given event is pinned to one route. Password rotation doesn't change its logical identity.
        self.binding = key("apprise-route", parts.hostname, parts.path.rstrip("/"), user, tag)

    def send(self, title, body):
        try:
            code, raw = self.http.request(
                "POST", self.url, data={"title": title, "body": body, "tag": self.tag,
                                        "format": "text", "type": "info"},
                headers={"Authorization": self._authorization, "Accept": "application/json"},
                via=self.connect_host, seconds=_TIMEOUT,
            )
            # 424 can include partial provider delivery, and malformed OK responses
            # or transport failures can occur after submission. Never auto-replay.
            if code in {400, 401, 403, 404, 405, 413, 415, 422, 429}:
                return "blocked"
            if code == 200 and len(raw) <= 65536:
                response = json.loads(raw)
                if (isinstance(response, dict) and "error" in response
                        and response["error"] is None and isinstance(response.get("details"), list)):
                    return "done"
        except (Error, OSError, UnicodeError, ValueError, TypeError):
            pass
        return "held"


def effect(binding, event, subject, text):
    return key("apprise-notice", event, binding), {
        "kind": "apprise", "record_key": binding, "status": "queued",
        "payload": json.dumps({"title": subject[:160], "body": text[:3800]}, ensure_ascii=False),
        "attempts": 0, "updated_at": now_text(),
    }


def send_pending(db, apprise):
    # Caller holds the same DNS cycle singleton as the other delivery modes.
    selectors = (equal("kind", "apprise"), equal("status", "queued", "sending"))
    sent = 0
    for n, job in enumerate(db.rows("ddm_effects", selectors, cap=1000)):
        if n >= 3 or apprise.http.remaining() < _TIMEOUT + 7:
            break
        op = job["$id"]
        if job["status"] == "sending":
            status(db, op, "held")
            continue
        try:
            payload = json.loads(job["payload"])
            title, body = payload["title"], payload["body"]
            if (
                job["record_key"] != apprise.binding or job.get("attempts") != 0
                or set(payload) != {"title", "body"}
                or not isinstance(title, str) or not 1 <= len(title) <= 160
                or not isinstance(body, str) or not 1 <= len(body) <= 3800
            ):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            status(db, op, "blocked")
            continue
        status(db, op, "sending", attempts=1)
        result = apprise.send(title, body)
        status(db, op, result)
        sent += int(result == "done")
    return sent
