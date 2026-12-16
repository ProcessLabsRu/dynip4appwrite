"""Read the exact TablesDB schema distributed with the app, without credentials."""
import json
from pathlib import Path

SCHEMA_FILE = Path(__file__).resolve().parents[1] / "schema" / "tables.json"


def full_manifest():
    return json.loads(SCHEMA_FILE.read_bytes())


def manifest():
    return {"runtime": "python-3.12", "tables": {
        name: spec for name, spec in full_manifest()["tables"].items() if name.startswith("ddm_")
    }}


if __name__ == "__main__":
    print(json.dumps(full_manifest(), indent=2))
