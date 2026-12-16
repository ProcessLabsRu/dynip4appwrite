"""Persistent Appwrite-specific mutex and operation state."""
from __future__ import annotations

from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from uuid import uuid4

from .net import Error


def now_text() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class Busy(Error):
    pass


@contextmanager
def singleton(db, name: str):
    """Never auto-expire locks: recovery must check the old runtime actually stopped."""
    owner = uuid4().hex
    try:
        # Without a successful response, no effects are allowed; possible orphan is explicit.
        db.create("ddm_locks", name, {"owner": owner, "acquired_at": now_text()})
    except Error as exc:
        if exc.status == 409:
            raise Busy("lock held", 409) from None
        raise
    try:
        yield
    finally:
        with suppress(Error):
            record = db.get("ddm_locks", name)
            if record and record.get("owner") == owner:
                db.delete("ddm_locks", name)


def equal(attribute, *values):
    return {"method": "equal", "attribute": attribute, "values": list(values)}


def journal(db, op_id: str, kind: str, record_key: str, payload: str):
    found = db.get("ddm_effects", op_id)
    if found:
        if (
            found.get("kind") != kind or found.get("record_key") != record_key
            or found.get("payload") != payload
            or found.get("status") not in {"queued", "sending", "held", "done", "stale", "blocked"}
        ):
            raise Error("effect identity mismatch")
        return found
    return db.create("ddm_effects", op_id, {
        "kind": kind, "record_key": record_key, "status": "queued", "payload": payload,
        "attempts": 0, "updated_at": now_text(),
    })


def status(db, op_id, state, *, attempts=None):
    data = {"status": state, "updated_at": now_text()}
    if attempts is not None:
        data["attempts"] = attempts
    db.change("ddm_effects", op_id, data)
