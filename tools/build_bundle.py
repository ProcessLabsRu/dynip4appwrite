"""Create the validated Appwrite source archive; no network or credentials."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "functions"))
from build_check import FILES, ROOT, compute, verify


def bundle() -> tuple[bytes, dict]:
    manifest = verify()
    files = {path: (ROOT / path).read_bytes() for path in FILES}
    files["RELEASE.json"] = json.dumps(manifest, sort_keys=True).encode()
    file = io.BytesIO()
    with (
        gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as out,
        tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar,
    ):
        for path, data in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return file.getvalue(), manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--refresh-manifest", action="store_true")
    args = parser.parse_args()
    if args.refresh_manifest:
        if args.archive is not None:
            parser.error("refresh the manifest and build separately")
        manifest = compute()
        path = ROOT / "RELEASE.json"
        if path.is_symlink():
            parser.error("cannot replace a linked manifest")
        adjacent = path.with_suffix(".json.new")
        with adjacent.open("xb") as file:
            file.write(json.dumps(manifest, sort_keys=True).encode())
        adjacent.replace(path)
        print(manifest["fingerprint"])
        return
    if args.archive is None:
        parser.error("archive filename is required")
    artifact, manifest = bundle()
    with args.archive.open("xb") as file:
        file.write(artifact)
    print(json.dumps({"fingerprint": manifest["fingerprint"], "sha256": hashlib.sha256(artifact).hexdigest(),
                      "bytes": len(artifact)}, sort_keys=True))


if __name__ == "__main__":
    main()
