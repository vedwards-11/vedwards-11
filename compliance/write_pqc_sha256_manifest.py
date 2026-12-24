#!/usr/bin/env python3
"""Write a flat, deterministic SHA-256 manifest for regular evidence files."""
import hashlib
import re
import sys
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9._-]+\Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(directory: Path) -> int:
    directory = directory.resolve(strict=True)
    paths = sorted(directory.iterdir(), key=lambda p: p.name)
    manifest = directory / "pqc_verification_suite.sha256"
    rows = []
    for path in paths:
        if path == manifest:
            continue
        if not NAME.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            print(f"Refusing non-regular or unsafe evidence entry: {path.name}", file=sys.stderr)
            return 2
        rows.append(f"{sha256_file(path)}  {path.name}\n")
    if not rows:
        print("No evidence files to manifest", file=sys.stderr)
        return 2
    with manifest.open("x", encoding="utf-8") as stream:
        stream.writelines(rows)
    print(f"Hashed {len(rows)} evidence files: {manifest}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: write_pqc_sha256_manifest.py RUN_DIRECTORY")
    raise SystemExit(main(Path(sys.argv[1])))
