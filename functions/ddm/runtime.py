"""Appwrite function adapters; no Appwrite function deploy code is included."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from pathlib import Path

from .cycle import IP_SOURCES, do_cycle
from .emailflow import EMAIL_PRODUCTION_DB, Messaging
from .manualsync import REQUEST_ID, sync as manual_sync
from .maxflow import handle_webhook
from .net import ID, Error, Http, Tables
from .state import Busy
from .appriseflow import Apprise
from .telegramflow import Telegram

ROOT = Path(__file__).resolve().parents[1]
STAGE_DB = re.compile(r"ddm-[0-9a-f]{12}-staging")
EPHEMERAL = re.compile(r"ephemeral_[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}")


def release():
    path = ROOT / "RELEASE.json"
    if not path.is_file():
        return "source-tree"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        files = doc["files"]
        for name, expected in files.items():
            f = ROOT / name
            if not f.resolve().is_relative_to(ROOT) or _sha(f) != expected:
                raise Error("packaged source checksum mismatch")
        if _fingerprint(files) != doc["fingerprint"]:
            raise Error("invalid packaged fingerprint")
        return doc["fingerprint"]
    except (OSError, KeyError, ValueError, TypeError):
        raise Error("invalid release manifest") from None


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fingerprint(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _mode(env):
    mode = env.get("DDM_MODE", "dry-run")
    if mode not in {"dry-run", "staging", "armed"}:
        raise Error("invalid DDM_MODE")
    if mode == "armed" and (
        env.get("DDM_ARM_CONFIRM") != env.get("DDM_DATABASE_ID") or release() == "source-tree"
    ):
        raise Error("production is disarmed")
    if mode == "staging" and not env.get("DDM_DATABASE_ID", "").endswith("-staging"):
        raise Error("staging database identity mismatch")
    return mode


def _header(req, name):
    values = [v for k, v in req.headers.items() if k.lower() == name]
    return values[0] if len(values) == 1 else ""


def _runtime_identity(env):
    project, function = env.get("DDM_PROJECT_ID", ""), env.get("DDM_FUNCTION_ID", "")
    return (
        ID.fullmatch(project) and ID.fullmatch(function)
        and project == env.get("APPWRITE_FUNCTION_PROJECT_ID")
        and function == env.get("APPWRITE_FUNCTION_ID")
    )


def _auth_key(req, env):
    mode = env.get("DDM_TABLES_AUTH", "pinned")
    if mode == "pinned":
        return env.get("DDM_TABLES_KEY")
    if mode != "ephemeral" or env.get("DDM_TABLES_KEY") or not _runtime_identity(env):
        raise Error("invalid TablesDB key mode or runtime identity")
    trigger = _header(req, "x-appwrite-trigger")
    token = _header(req, "x-appwrite-key")
    if (
        trigger not in {"http", "schedule"}
        or not isinstance(token, str) or len(token) > 4096 or not EPHEMERAL.fullmatch(token)
    ):
        raise Error("missing trusted Appwrite key")
    return token


def tables(env, req, *, seconds=65):
    http = Http(seconds=seconds)
    db = Tables(
        http, env.get("DDM_APPWRITE_ENDPOINT", ""), env.get("DDM_APPWRITE_DIRECT_HOST", ""),
        env.get("DDM_PROJECT_ID", ""), env.get("DDM_DATABASE_ID", ""),
        _auth_key(req, env),
    )
    return db, http


def _control(req, env):
    given = _header(req, "x-ddm-control-secret")
    expected = env.get("DDM_CONTROL_SECRET", "")
    return (
        isinstance(given, str) and len(given) <= 256 and 32 <= len(expected) <= 256
        and hmac.compare_digest(given.encode(), expected.encode())
    )


def _cycle_config(env):
    """Only non-sensitive operator choices; network destinations are fixed in the release."""
    sources = IP_SOURCES
    raw = env.get("DDM_IP_PROVIDERS")
    if raw is not None:
        allowed = dict(IP_SOURCES)
        if not isinstance(raw, str) or not 1 <= len(raw) <= len(",".join(allowed)):
            raise Error("invalid IP provider selection")
        names = raw.split(",")
        if len(set(names)) != len(names) or any(name not in allowed for name in names):
            raise Error("invalid IP provider selection")
        sources = tuple((name, allowed[name]) for name in names)

    interval = env.get("DDM_INVENTORY_INTERVAL", "86400")
    if (
        not isinstance(interval, str) or not re.fullmatch(r"0|[1-9][0-9]{0,5}", interval)
        or int(interval) > 604800
    ):
        raise Error("invalid inventory interval")
    return sources, int(interval)


def _sync_control(req, env):
    given = _header(req, "x-ddm-sync-secret")
    expected = env.get("DDM_MANUAL_SYNC_SECRET", "")
    return (
        isinstance(given, str) and len(given) <= 256
        and isinstance(expected, str) and 32 <= len(expected) <= 256
        and expected != env.get("DDM_CONTROL_SECRET")
        and hmac.compare_digest(given.encode(), expected.encode())
    )


def _notify_channel(env):
    channel = env.get("DDM_NOTIFY_CHANNEL", "")
    opt_in = env.get("DDM_ENABLE_APPRISE", "0")
    if opt_in not in {"0", "1"}:
        raise Error("invalid Apprise notification opt-in")
    if opt_in == "1":
        if channel not in {"apprise", "telegram"}:
            raise Error("Apprise requires an explicit migration channel")
        return "apprise"
    return channel


def cycle_main(context, env=os.environ):
    manual = False
    try:
        mode = _mode(env)
        req = context.req
        # Appwrite 2.8 strips caller-supplied reserved headers on both ingress
        # paths. The per-request trigger is authoritative; v5 has no dynamic
        # APPWRITE_FUNCTION_TRIGGER process variable.
        trigger = _header(req, "x-appwrite-trigger")
        scheduled = (
            env.get("DDM_TRUST_APPWRITE_SCHEDULER") == "1"
            and _runtime_identity(env) and trigger == "schedule"
        )
        manual = not scheduled and req.path == "/sync"
        if manual:
            if not _sync_control(req, env):
                return context.res.json({"status": "unauthorized"}, 401)
            if req.method != "POST":
                return context.res.json({"status": "method-not-allowed"}, 405, {"Allow": "POST"})
            if (
                mode != "armed" or trigger != "http" or not _runtime_identity(env)
                or env.get("DDM_TABLES_AUTH") != "ephemeral"
                or env.get("DDM_DATABASE_ID") != EMAIL_PRODUCTION_DB
                or env.get("DDM_ENABLE_MANUAL_SYNC") != "1"
                or _notify_channel(env) not in {"apprise", "telegram", "none"}
                or env.get("DDM_TRUST_APPWRITE_SCHEDULER") != "1"
            ):
                return context.res.json({"status": "manual-sync-disabled"}, 403)
            request_id = _header(req, "x-ddm-request-id")
            if (
                not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id)
                or req.body_binary not in (None, b"") or getattr(req, "query_string", "")
            ):
                return context.res.json({"status": "invalid-manual-sync-request"}, 400)
        elif not scheduled and not _control(req, env):
            return context.res.json({"status": "unauthorized"}, 401)
        ip_sources, inventory_interval = _cycle_config(env)
        catalog_opt = env.get("DDM_ENABLE_SUBDOMAIN_CATALOG", "0")
        if catalog_opt not in {"0", "1"}:
            raise Error("invalid subdomain catalog opt-in")
        include_subdomains = catalog_opt == "1"
        if req.path == "/health" and not scheduled:
            return context.res.json({"release": release(), "mode": mode})
        synthetic_tick = (
            not scheduled and mode == "staging" and env.get("DDM_ALLOW_SYNTHETIC_TICK") == "1"
            and STAGE_DB.fullmatch(env.get("DDM_DATABASE_ID", ""))
            and _runtime_identity(env) and trigger == "http"
            and req.method == "POST" and req.path == "/staging-tick"
        )
        if not scheduled and not synthetic_tick and not manual and (
            req.method != "POST" or req.path not in {"/", "/dry-run"}
        ):
            return context.res.json({"status": "not-found"}, 404)
        if not scheduled and not synthetic_tick and not manual:
            # Ordinary authorized direct calls are read-only outside an explicit
            # synthetic staging test and dedicated operator /sync route.
            mode = "dry-run"
        db, http = tables(env, req)
        email, max_token, no_notifications, telegram, apprise = None, None, False, None, None
        if mode == "armed":
            channel = _notify_channel(env)
            if channel == "email" and (
                env.get("DDM_ENABLE_EMAIL") == "1"
                and env.get("DDM_DATABASE_ID") == EMAIL_PRODUCTION_DB
                and env.get("DDM_TABLES_AUTH") == "ephemeral" and not any(env.get(k) for k in (
                    "DDM_MAX_SEND_TOKEN", "DDM_MAX_CA_PEM", "DDM_MAX_CA_SHA256",
                    "DDM_MAX_WEBHOOK_SECRET", "DDM_MAX_BOT_ID",
                ))
                and env.get("DDM_EMAIL_TARGET_ID") == env.get("DDM_EMAIL_TARGET_CONFIRM")
            ):
                deployed = release()
                if not hmac.compare_digest(env.get("DDM_EMAIL_RELEASE_CONFIRM", ""), deployed):
                    raise Error("exact email release is not confirmed")
                email = Messaging(db, env.get("DDM_EMAIL_TARGET_ID"))
                email.verify_preflight(
                    env.get("DDM_PROJECT_ID"), deployed, env.get("DDM_EMAIL_TARGET_SHA256"),
                )
            elif channel == "apprise" and (
                env.get("DDM_ENABLE_APPRISE") == "1"
                and env.get("DDM_DATABASE_ID") == EMAIL_PRODUCTION_DB
                and _runtime_identity(env) and env.get("DDM_TABLES_AUTH") == "ephemeral"
                and not any(value for name, value in env.items()
                            if name.startswith(("DDM_EMAIL_", "DDM_MAX_", "DDM_SMTP_")))
                and not env.get("DDM_ENABLE_EMAIL")
            ):
                if not hmac.compare_digest(env.get("DDM_APPRISE_RELEASE_CONFIRM", ""), release()):
                    raise Error("exact Apprise release is not confirmed")
                apprise = Apprise(
                    http, env.get("DDM_APPRISE_URL"), env.get("DDM_APPRISE_USER"),
                    env.get("DDM_APPRISE_PASSWORD"), env.get("DDM_APPRISE_TAG"),
                    connect_host=env.get("DDM_APPRISE_CONNECT_HOST") or None,
                )
            elif channel == "telegram" and (
                env.get("DDM_ENABLE_TELEGRAM") == "1"
                and env.get("DDM_DATABASE_ID") == EMAIL_PRODUCTION_DB
                and _runtime_identity(env) and env.get("DDM_TABLES_AUTH") == "ephemeral"
                and not any(value for name, value in env.items()
                            if name.startswith(("DDM_EMAIL_", "DDM_MAX_", "DDM_SMTP_")))
                and not env.get("DDM_ENABLE_EMAIL")
                and env.get("DDM_TELEGRAM_CHAT_ID") == env.get("DDM_TELEGRAM_CHAT_CONFIRM")
            ):
                deployed = release()
                if not hmac.compare_digest(env.get("DDM_TELEGRAM_RELEASE_CONFIRM", ""), deployed):
                    raise Error("exact Telegram release is not confirmed")
                telegram = Telegram(
                    http, env.get("DDM_TELEGRAM_BOT_TOKEN"), env.get("DDM_TELEGRAM_CHAT_ID"),
                    tunnel_host=env.get("DDM_TELEGRAM_TUNNEL_HOST"),
                    tunnel_port=env.get("DDM_TELEGRAM_TUNNEL_PORT"),
                )
            elif channel == "none" and (
                env.get("DDM_ENABLE_DNS_ONLY") == "1"
                and env.get("DDM_DATABASE_ID") == EMAIL_PRODUCTION_DB
                and _runtime_identity(env) and env.get("DDM_TABLES_AUTH") == "ephemeral"
                and not any(value for name, value in env.items()
                            if name.startswith(("DDM_EMAIL_", "DDM_MAX_", "DDM_SMTP_")))
                and not env.get("DDM_ENABLE_EMAIL")
            ):
                deployed = release()
                if not hmac.compare_digest(env.get("DDM_DNS_RELEASE_CONFIRM", ""), deployed):
                    raise Error("exact DNS-only release is not confirmed")
                no_notifications = True
            elif channel == "max" and not (env.get("DDM_EMAIL_TARGET_ID") or env.get("DDM_EMAIL_TARGET_CONFIRM")):
                max_token = env.get("DDM_MAX_SEND_TOKEN")
                if env.get("DDM_MAX_CA_PEM") or env.get("DDM_MAX_CA_SHA256"):
                    http.add_max_ca(env.get("DDM_MAX_CA_PEM", ""), env.get("DDM_MAX_CA_SHA256", ""))
            else:
                raise Error("explicit exclusive notification channel required")
        if manual:
            selection = (
                ("apprise", apprise.binding) if apprise else
                ("telegram", telegram.binding) if telegram else ("none", None)
            )
            result, code = manual_sync(
                db, http, request_id=request_id, timeweb_token=env.get("DDM_TIMEWEB_TOKEN"),
                selection=selection, sources=ip_sources, include_subdomains=include_subdomains,
            )
            result |= {"release": release()}
            if result.get("retry_after"):
                return context.res.json(result, code, {"Retry-After": str(result["retry_after"])})
            return context.res.json(result, code)
        result = do_cycle(
            db, http, mode=mode, timeweb_token=env.get("DDM_TIMEWEB_TOKEN"),
            max_token=max_token, email_messaging=email, no_notifications=no_notifications, telegram=telegram,
            apprise=apprise,
            inventory_interval=inventory_interval, ip_sources=ip_sources,
            include_subdomains=include_subdomains,
        )
        if scheduled and mode == "armed" and apprise is not None:
            result = result | {"notifications": "apprise"}
        return context.res.json(result | {"release": release()})
    except Busy:
        if manual:
            return context.res.json({"status": "busy", "retryable": True, "retry_after": 15}, 409,
                                    {"Retry-After": "15"})
        return context.res.json({"status": "busy"}, 409)
    except (Error, OSError, ValueError, KeyError, TypeError):
        return context.res.json({"status": "unavailable"}, 503)


def webhook_main(context, env=os.environ):
    try:
        mode = _mode(env)
        if mode == "dry-run" or env.get("DDM_NOTIFY_CHANNEL") in {"apprise", "email", "none", "telegram"}:
            return context.res.json({"status": "webhook-disabled"}, 503)
        req = context.req
        db, _ = tables(env, req, seconds=18)
        code, result = handle_webhook(
            db, req.method, req.path, req.headers, req.body_binary,
            secret=env.get("DDM_MAX_WEBHOOK_SECRET", ""), bot_id=env.get("DDM_MAX_BOT_ID", ""),
        )
        return context.res.json(result, code)
    except (Error, OSError, ValueError, KeyError, TypeError):
        return context.res.json({"status": "unavailable"}, 503)
