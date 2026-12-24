#!/usr/bin/env python3
"""Snapshot a CBOM and its digest-bound evidence into a flat run directory."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _components(items: Any):
    if not isinstance(items, list):
        raise ValueError("components must be an array")
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("component entries must be objects")
        yield item
        yield from _components(item.get("components", []))


def _stream_copy(source: Path, destination: Path) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as src, destination.open("xb") as dst:
        while chunk := src.read(1024 * 1024):
            digest.update(chunk)
            dst.write(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    return digest.hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(source: Path, evidence_root: Path, output_dir: Path) -> dict:
    raw = source.read_bytes()
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=_reject_constant)
    if not isinstance(data, dict):
        raise ValueError("CBOM must be an object")
    components = data.get("components", [])
    if not isinstance(components, list):
        raise ValueError("CBOM components must be an array")
    metadata = data.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("CBOM metadata must be an object")
    subject = metadata.get("component") if isinstance(metadata, dict) else None
    if subject is not None and not isinstance(subject, dict):
        raise ValueError("CBOM metadata.component must be an object")
    root = evidence_root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Evidence root must be a directory")
    output_dir.mkdir(parents=True, exist_ok=True)
    if output_dir.is_symlink():
        raise ValueError("Output directory cannot be a symbolic link")

    evidence_entries = []
    roots = ([subject] if subject is not None else []) + components
    for component in _components(roots):
        if component.get("type") != "cryptographic-asset":
            continue
        properties = component.get("properties", [])
        if not isinstance(properties, list):
            raise ValueError("Cryptographic asset properties must be an array")
        props = {}
        for prop in properties:
            if not isinstance(prop, dict) or not isinstance(prop.get("name"), str):
                raise ValueError("Invalid CBOM property")
            if prop["name"] in props:
                raise ValueError(f"Duplicate property {prop['name']!r}")
            props[prop["name"]] = prop
        evidence_prop = props.get("pqc:evidence-file")
        if evidence_prop is None:
            continue
        relative = evidence_prop.get("value")
        if not isinstance(relative, str) or not relative:
            raise ValueError("pqc:evidence-file must be a relative path")
        relpath = PurePosixPath(relative)
        if relpath.is_absolute() or any(part in {"", ".", ".."} for part in relpath.parts):
            raise ValueError("Evidence file path must stay beneath the declared evidence root")
        source_path = root
        for part in relpath.parts:
            source_path = source_path / part
            if source_path.is_symlink():
                raise ValueError("Evidence files and parent paths cannot be symlinks")
        source_path = source_path.resolve(strict=True)
        if not source_path.is_relative_to(root) or not source_path.is_file():
            raise ValueError("Evidence file must be a regular file beneath evidence root")

        # Name the snapshot by its verified contents, not by an untrusted source path.
        expected = props.get("pqc:evidence-sha256", {}).get("value")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("Every referenced evidence file requires a SHA-256 digest")
        source_actual = _file_sha256(source_path)
        if source_actual != expected:
            raise ValueError("Evidence contents do not match the CBOM SHA-256")
        destination_name = f"evidence_{expected}.bin"
        destination = output_dir / destination_name
        if destination.is_symlink() or (destination.exists() and not destination.is_file()):
            raise ValueError("Evidence snapshot destination must be a regular file")
        if destination.exists():
            actual = _file_sha256(destination)
        else:
            actual = _stream_copy(source_path, destination)
        if actual != expected:
            raise ValueError("Evidence contents do not match the CBOM SHA-256")
        evidence_prop["value"] = destination_name
        evidence_entries.append({
            "asset": component.get("name", "<unnamed>"),
            "file": destination_name,
            "sha256": actual,
        })

    output_cbom = output_dir / "pqc_cbom.json"
    output_report = output_dir / "cbom_snapshot_report.json"
    if output_cbom.exists() or output_report.exists():
        raise FileExistsError("CBOM snapshot outputs already exist")
    output_cbom.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
    report = {
        "source_cbom_sha256": hashlib.sha256(raw).hexdigest(),
        "snapshot_cbom_sha256": hashlib.sha256(output_cbom.read_bytes()).hexdigest(),
        "evidence_files": evidence_entries,
    }
    output_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cbom", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = snapshot(args.cbom, args.evidence_root, args.out_dir)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        parser.exit(2, f"CBOM/evidence snapshot failed ({type(exc).__name__})\n")
    print(f"Snapshotted CBOM and {len(result['evidence_files'])} evidence file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
