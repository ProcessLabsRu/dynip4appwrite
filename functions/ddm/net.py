"""Bounded HTTP transport and TablesDB API, no proxy/redirect or public fallback."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.parse import urlencode, urlsplit

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,35}")
MAX_BODY = 2_000_000
MAX_HOST = "platform-api2.max.ru"
_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----")



class Error(RuntimeError):
    def __init__(self, kind: str, status: int = 0):
        self.kind, self.status = kind, status
        super().__init__(f"{kind} ({status})")


def key(*parts: object) -> str:
    payload = json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(payload).hexdigest()[:36]


TELEGRAM_HOST = "api.telegram.org"
_TELEGRAM_FORWARD_PATH = re.compile(r"/bot[0-9]{6,16}:[A-Za-z0-9_-]{20,128}/sendMessage")
_PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def telegram_forward(host, port):
    if not isinstance(host, str) or type(port) is not int or not 1 <= port <= 65535:
        raise Error("invalid Telegram TCP forward")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        raise Error("invalid Telegram TCP forward") from None
    if str(ip) != host or not any(ip in net and ip not in (net.network_address, net.broadcast_address)
                                  for net in _PRIVATE_NETWORKS):
        raise Error("Telegram TCP forward must be a private IPv4 literal")
    return host, port


class Http:
    def __init__(self, seconds: float = 65):
        self.deadline = time.monotonic() + seconds
        self.tls = ssl.create_default_context()
        self.max_tls = None

    def add_max_ca(self, pem: str, expected: str) -> None:
        """Extend trust exclusively for requests to the fixed MAX provider host."""
        if (
            not 1 <= len(pem) <= 8192 or not pem.isascii()
            or re.fullmatch(r"[a-f0-9]{64}", expected) is None
            or not hmac.compare_digest(hashlib.sha256(pem.encode("ascii")).hexdigest(), expected)
        ):
            raise Error("MAX CA checksum or size invalid")
        clean = pem.replace("\r\n", "\n").strip()
        blocks = _CERT.findall(clean)
        if not blocks or _CERT.sub("", clean).strip():
            raise Error("MAX CA bundle must contain certificates only")
        try:
            tls = ssl.create_default_context()
            tls.load_verify_locations(cadata=clean)
            roots = set(tls.get_ca_certs(binary_form=True))
            if not all(ssl.PEM_cert_to_DER_cert(block) in roots for block in blocks):
                raise Error("MAX bundle contains a non-CA certificate")
        except (ssl.SSLError, ValueError):
            raise Error("invalid MAX CA certificate") from None
        self.max_tls = tls

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def request(
        self, method: str, url: str, *, data=None, headers=None, via=None, seconds: float = 5,
        telegram_tunnel=None,
    ) -> tuple[int, bytes]:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or parsed.port not in (None, 443)
        ):
            raise Error("unsafe endpoint")
        forward = None
        if telegram_tunnel is not None:
            if (
                type(telegram_tunnel) is not tuple or len(telegram_tunnel) != 2 or via
                or parsed.netloc != TELEGRAM_HOST or parsed.query or method != "POST"
                or not _TELEGRAM_FORWARD_PATH.fullmatch(parsed.path)
                or any(name.lower() == "host" for name in (headers or {}))
            ):
                raise Error("TCP forward is restricted to fixed Telegram sendMessage")
            forward = telegram_forward(*telegram_tunnel)
        timeout = min(seconds, self.remaining())
        if timeout <= 0.1:
            raise Error("deadline")
        tls = self.max_tls if self.max_tls is not None and parsed.hostname == MAX_HOST else self.tls
        conn = http.client.HTTPSConnection(parsed.hostname, 443, timeout=timeout, context=tls)
        if forward or via:
            # Only TCP is redirected; HTTPSConnection still uses public Host/SNI and verifies TLS.
            tcp_endpoint = forward or (via, 443)
            conn._create_connection = lambda _addr, *args: socket.create_connection(
                tcp_endpoint, *args,
            )
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        head = {**(headers or {}), "User-Agent": "ProcessLabs-DDM/2"}
        if data is not None:
            head["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=None if data is None else json.dumps(data), headers=head)
            response = conn.getresponse()
            result = bytearray()
            while True:
                left = min(seconds, self.remaining())
                if left <= 0:
                    raise Error("deadline")
                if conn.sock:
                    conn.sock.settimeout(left)
                chunk = response.read1(16_384)
                if not chunk:
                    break
                result.extend(chunk)
                if len(result) > MAX_BODY:
                    raise Error("response too large")
            return response.status, bytes(result)
        except (OSError, http.client.HTTPException):
            raise Error("transport") from None
        finally:
            conn.close()


class Tables:
    def __init__(self, http, endpoint: str, direct_host: str, project: str, database: str, api_key):
        p = urlsplit(endpoint.rstrip("/"))
        if p.path != "/v1" or p.query or p.fragment or p.username or p.password:
            raise Error("invalid TablesDB endpoint")
        if not direct_host or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,253}", direct_host):
            raise Error("internal TablesDB route required")
        if not ID.fullmatch(project) or not ID.fullmatch(database) or not api_key:
            raise Error("missing TablesDB configuration")
        self.base = endpoint.rstrip("/")
        self.via = direct_host
        self.database = database
        self.http = http
        self.headers = {"X-Appwrite-Project": project, "X-Appwrite-Key": api_key}

    def call(self, method, path, *, data=None, params=None, missing=False):
        url = self.base + "/tablesdb/" + path
        if params:
            url += "?" + urlencode(params, doseq=True)
        status, body = self.http.request(method, url, data=data, headers=self.headers, via=self.via)
        if status == 404 and missing:
            return None
        if status == 204:
            return {}
        if not 200 <= status < 300:
            raise Error("Appwrite request rejected", status)
        try:
            value = json.loads(body)
        except (ValueError, UnicodeError):
            raise Error("invalid Appwrite body") from None
        if not isinstance(value, dict):
            raise Error("invalid Appwrite response")
        return value

    def path(self, table, row=None):
        if not ID.fullmatch(table) or (row is not None and not ID.fullmatch(row)):
            raise Error("invalid Appwrite identifier")
        return f"{self.database}/tables/{table}/rows" + (f"/{row}" if row is not None else "")

    def get(self, table, row, tx=None):
        return self.call(
            "GET", self.path(table, row), missing=True, params={"transactionId": tx} if tx else None,
        )

    def rows(self, table, filters=(), cap=1000):
        n = 0
        marker = None
        while True:
            queries = [
                *filters, {"method": "limit", "values": [100]},
                {"method": "orderAsc", "attribute": "$id"},
            ]
            if marker:
                queries.append({"method": "cursorAfter", "values": [marker]})
            page = self.call("GET", self.path(table), params={
                "queries[]": [json.dumps(q, separators=(",", ":")) for q in queries],
                "total": "false",
            }).get("rows")
            if not isinstance(page, list) or not all(
                isinstance(r, dict) and isinstance(r.get("$id"), str) for r in page
            ):
                raise Error("invalid Appwrite row page")
            n += len(page)
            if n > cap:
                raise Error("row cap")
            yield from page
            if len(page) < 100:
                return
            if page[-1]["$id"] == marker:
                raise Error("cursor did not advance")
            marker = page[-1]["$id"]

    def create(self, table, row, data, tx=None):
        payload = {"rowId": row, "data": data}
        if tx:
            payload["transactionId"] = tx
        return self.call("POST", self.path(table), data=payload)

    def change(self, table, row, data, tx=None, *, upsert=False):
        payload = {"data": data}
        if tx:
            payload["transactionId"] = tx
        return self.call("PUT" if upsert else "PATCH", self.path(table, row), data=payload)

    def delete(self, table, row):
        return self.call("DELETE", self.path(table, row))

    def begin(self):
        tx = self.call("POST", "transactions", data={"ttl": 80}).get("$id")
        if not isinstance(tx, str) or not ID.fullmatch(tx):
            raise Error("invalid transaction identity")
        return tx

    def finish(self, tx, action):
        return self.call("PATCH", "transactions/" + tx, data={action: True})
