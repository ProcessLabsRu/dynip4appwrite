"""Validate the exact source approved for the Appwrite Git build (stdlib only)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FILES = (
    "ip_cycle.py", "max_webhook.py", "ddm/__init__.py", "ddm/net.py", "ddm/state.py",
    "ddm/maxflow.py", "ddm/cycle.py", "ddm/runtime.py", "ddm/inventory.py", "ddm/emailflow.py",
    "ddm/appriseflow.py", "ddm/telegramflow.py", "ddm/manualsync.py", "ddm/subdomain_catalog.py",
)
RUNTIME = "python-3.12"


def compute(root: Path = ROOT) -> dict:
    entries = {}
    for name in FILES:
        path = root / name
        if not path.is_file() or path.is_symlink() or path.resolve() != root / name:
            raise ValueError(f"release member must be a regular in-tree file: {name}")
        entries[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    fingerprint = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"python": RUNTIME, "files": entries, "fingerprint": fingerprint}


def verify(root: Path = ROOT) -> dict:
    lock = root / "RELEASE.json"
    if lock.is_symlink() or not lock.is_file():
        raise ValueError("checked-in release manifest missing or linked")
    current = compute(root)
    if json.loads(lock.read_bytes()) != current:
        raise ValueError("release manifest differs from source; review changes and regenerate explicitly")
    return current


if __name__ == "__main__":
    try:
        print("Verified Appwrite release:", verify()["fingerprint"])
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from None
