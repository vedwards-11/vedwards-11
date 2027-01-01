#!/usr/bin/env python3
"""Local-only inventory verification; no legal certification or cloud uploads."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from datetime import datetime, timezone

import rfc8785

HASH = re.compile(r"[0-9a-fA-F]{64}\Z")
OUTPUT_FIELDS = (
    "File_Basename", "Size_Bytes", "SHA256", "Verification_Status",
    "Dedup_Status", "Canonical_Reference_Path",
)
TREE_ALGORITHM = "SORTED-SHA256-DIGESTS-DUPLICATE-ODD-v1 (not RFC 6962)"


def digest_file(path: Path) -> tuple[str, int]:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        digest = hashlib.sha256()
        size = 0
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
        after = os.fstat(stream.fileno())
    current = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or identity(after) != identity(current) or size != after.st_size:
        raise ValueError(f"File changed while being read: {path}")
    return digest.hexdigest(), size


def merkle_root(digests: list[str]) -> str:
    """Compatibility tree: sorted digest leaves, duplicate final odd node."""
    layer = [bytes.fromhex(value) for value in sorted(digests)]
    if not layer:
        return hashlib.sha256(b"").hexdigest()
    while len(layer) > 1:
        layer = [
            hashlib.sha256(layer[i] + layer[min(i + 1, len(layer) - 1)]).digest()
            for i in range(0, len(layer), 2)
        ]
    return layer[0].hex()


def normalized_name(name: str) -> str:
    stem, ext = os.path.splitext(name)
    stem = re.sub(r"^[A-Z0-9_]+\s*=\s*", "", stem)
    stem = re.sub(r"""[^\w.-]+""", "_", stem, flags=re.ASCII).strip("._-")
    ext = re.sub(r"[^\w.]+", "_", ext, flags=re.ASCII).rstrip("._")
    return (stem or "normalized_artifact") + ext


def is_sealed(path: Path, sealed_roots: list[Path]) -> bool:
    return any("77xyz9_latest" in part.casefold() for part in path.parts) or any(
        path == root or root in path.parents for root in sealed_roots
    )


def read_inventory(inventory: Path, sealed_roots: list[Path], include_sealed: bool):
    with inventory.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames or []
        if "Full_Path" not in fields or len(fields) != len(set(fields)):
            raise ValueError("CSV needs unique headers including Full_Path")
        rows = []
        seen = set()
        for number, row in enumerate(reader, 2):
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"Malformed CSV row {number}")
            path = Path(row["Full_Path"])
            if not row["Full_Path"] or not path.is_absolute():
                raise ValueError(f"Full_Path must be absolute at row {number}")
            lexical = Path(os.path.abspath(path))
            resolved = path.resolve()
            if not include_sealed and (
                is_sealed(lexical, sealed_roots) or is_sealed(resolved, sealed_roots)
            ):
                # Excluded entries are not opened or exported in the public packet.
                rows.append(None)
                continue
            if lexical != resolved:
                raise ValueError(f"Symlink or non-canonical source path at row {number}: {path}")
            if path in seen:
                raise ValueError(f"Repeated source path at row {number}: {path}")
            seen.add(path)
            row["Full_Path"] = str(path)
            row["File_Basename"] = path.name
            rows.append(row)
    included = [row for row in rows if row is not None]
    if not included:
        raise ValueError("No included source files")
    return fields, included, len(rows) - len(included)


def plan_renames(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    plans = []
    reserved = {os.path.normcase(row["Full_Path"]).casefold() for row in rows}
    for row in rows:
        source = Path(row["Full_Path"])
        clean = normalized_name(source.name)
        if clean == source.name:
            continue
        candidate = source.with_name(clean)
        counter = 0
        while os.path.lexists(candidate) or str(candidate).casefold() in reserved:
            counter += 1
            stem, ext = os.path.splitext(clean)
            candidate = source.with_name(f"{stem}_dup{counter}{ext}")
        reserved.add(str(candidate).casefold())
        plans.append({"original_path": str(source), "normalized_path": str(candidate)})
    return plans


def rename_verified(source: Path, target: Path, expected: str) -> None:
    if digest_file(source)[0] != expected:
        raise ValueError(f"Source changed before rename: {source}")
    # link() fails if the destination exists, unlike POSIX rename().
    os.link(source, target, follow_symlinks=False)
    if digest_file(target)[0] != expected or not os.path.samefile(source, target):
        raise ValueError(f"Rename verification failed; both paths retained: {target}")
    source.unlink()


def write_csv(path: Path, fields: list[str], rows: list[dict[str, str]]) -> None:
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def run(inventory: Path, output: Path, *, apply: bool = False,
        include_sealed: bool = False, sealed_roots: list[Path] | None = None) -> Path:
    inventory = inventory.resolve(strict=True)
    roots = [root.resolve() for root in (sealed_roots or [])]
    if not include_sealed and is_sealed(inventory, roots):
        raise ValueError("Inventory itself is under an excluded sealed root")
    fields, rows, excluded = read_inventory(inventory, roots, include_sealed)
    plans = plan_renames(rows)
    output = output.resolve()
    if output == inventory or any(
        output == Path(row["Full_Path"]) or Path(row["Full_Path"]) in output.parents
        for row in rows
    ):
        raise ValueError("Output directory conflicts with a source file")
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if output.stat().st_mode & 0o077:
        raise ValueError("Output directory must be private (mode 0700); choose a new directory")
    work = Path(tempfile.mkdtemp(prefix=".incomplete-", dir=output))
    audit = work / "rename_audit.jsonl"
    try:
        print("[1/8] Inventory validated; sealed exclusions counted but not exported")
        for row in rows:
            digest, size = digest_file(Path(row["Full_Path"]))
            previous = row.get("SHA256", "").strip()
            if HASH.fullmatch(previous) and digest != previous.lower():
                raise ValueError(f"Inventory digest mismatch: {row['Full_Path']}")
            row["SHA256"], row["Size_Bytes"] = digest, str(size)
            row["Verification_Status"] = "READ_AND_SHA256_VERIFIED"
        print("[2/8] Every included source file hashed")
        by_path = {row["Full_Path"]: row for row in rows}
        with audit.open("x", encoding="utf-8") as log:
            for plan in plans:
                row = by_path[plan["original_path"]]
                event = dict(plan, pre_sha256=row["SHA256"],
                             status="RENAME_INTENT" if apply else "DRY_RUN_PLANNED")
                log.write(json.dumps(event) + "\n")
                log.flush()
                os.fsync(log.fileno())
                if apply:
                    rename_verified(Path(plan["original_path"]), Path(plan["normalized_path"]), row["SHA256"])
                    row["Full_Path"] = plan["normalized_path"]
                    row["File_Basename"] = Path(row["Full_Path"]).name
                    event.update(status="RENAMED_VERIFIED", post_sha256=row["SHA256"])
                    log.write(json.dumps(event) + "\n")
                    log.flush()
                    os.fsync(log.fileno())
        print("[3/8] Rename plan recorded" + (" and applied" if apply else " (sources unchanged)"))
        groups: dict[str, list[dict[str, str]]] = {}
        for row in rows:
            groups.setdefault(row["SHA256"], []).append(row)
        for group in groups.values():
            primary = min(group, key=lambda row: (len(row["Full_Path"]), row["Full_Path"]))
            for row in group:
                row["Dedup_Status"] = "CANONICAL" if row is primary else "EXACT_SHA256_DUPLICATE"
                row["Canonical_Reference_Path"] = primary["Full_Path"]
        print("[4/8] Duplicates labeled; no files deleted; classifications preserved")
        records = []
        for index, row in enumerate(rows, 1):
            entry = {"record_index": index, "inventory": row}
            entry["jcs_entry_sha256"] = hashlib.sha256(rfc8785.dumps(entry)).hexdigest()
            records.append(entry)
        payload = {
            "schema_version": "vault-inventory-1",
            "canonicalization_standard": "RFC8785-JCS",
            "tree_algorithm": TREE_ALGORITHM,
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "mode": "apply" if apply else "dry-run",
            "includes_sealed": include_sealed,
            "excluded_sealed_count": excluded,
            "artifact_count_total": len(rows),
            "artifact_count_verified_sha256": len(rows),
            "artifact_count_exact_duplicates": len(rows) - len(groups),
            "merkle_root_sha256": merkle_root([row["SHA256"] for row in rows]),
            "records": records,
        }
        manifest = work / "inventory.rfc8785.json"
        manifest.write_bytes(rfc8785.dumps(payload))
        write_csv(work / "inventory.csv", list(dict.fromkeys(fields + list(OUTPUT_FIELDS))), rows)
        print("[5/8] JCS manifest and custom Merkle root generated")
        verify_manifest(manifest)
        print("[6/8] Manifest, entry hashes, tree, and current source bytes reverified")
        report = (
            "LOCAL VERIFICATION REPORT - NOT A LEGAL CERTIFICATION\n\n"
            f"Mode: {payload['mode']}\nIncluded files read and reverified: {len(rows)}\n"
            f"Excluded sealed entries: {excluded}\n"
            f"Exact duplicate entries (not deleted): {len(rows) - len(groups)}\n"
            f"Renames {'applied' if apply else 'planned only'}: {len(plans)}\n"
            f"Tree algorithm: {TREE_ALGORITHM}\n\n"
            "No cloud upload, retention lock, optical image creation, disc burning,\n"
            "service, court filing, or legal authentication was performed.\n"
            "Checksums detect byte differences against this local baseline; they do\n"
            "not establish provenance, authorship, admissibility, or an earlier date.\n"
            "Only included inventory files are covered; inventory completeness is not proven.\n"
            "Any declaration requires personal review and signature by a qualified declarant.\n"
        )
        (work / "verification_report.txt").write_text(report, encoding="utf-8")
        print("[7/8] Factual, unsigned verification report generated")
        checksums = []
        for artifact in sorted(work.iterdir()):
            checksums.append(f"{digest_file(artifact)[0]}  {artifact.name}\n")
        (work / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")
        verify_checksums(work)
        destination = work.with_name("run-" + work.name.removeprefix(".incomplete-"))
        work.rename(destination)
        print(f"[8/8] Packet checksums verified: {destination}")
        return destination
    except (OSError, ValueError, TypeError, rfc8785.CanonicalizationError) as error:
        (work / "FAILED.txt").write_text(f"INCOMPLETE - NOT VERIFIED\n{error}\n", encoding="utf-8")
        raise ValueError(f"{error}\nIncomplete reports and rename audit retained at {work}") from error


def verify_manifest(path: Path) -> None:
    raw = path.read_bytes()
    payload = json.loads(raw)
    if rfc8785.dumps(payload) != raw:
        raise ValueError("Manifest is not canonical RFC 8785 JSON")
    if payload["schema_version"] != "vault-inventory-1" or payload["tree_algorithm"] != TREE_ALGORITHM:
        raise ValueError("Unsupported manifest schema or tree")
    digests = []
    paths = set()
    for entry in payload["records"]:
        content = {key: value for key, value in entry.items() if key != "jcs_entry_sha256"}
        if hashlib.sha256(rfc8785.dumps(content)).hexdigest() != entry["jcs_entry_sha256"]:
            raise ValueError("Entry checksum mismatch")
        row = entry["inventory"]
        source = Path(row["Full_Path"])
        if not source.is_absolute() or source.resolve() != source or source in paths:
            raise ValueError("Invalid, symlinked, or repeated manifest source path")
        paths.add(source)
        actual, size = digest_file(source)
        if actual != row["SHA256"] or str(size) != row["Size_Bytes"]:
            raise ValueError(f"Source no longer matches manifest: {source}")
        digests.append(actual)
    if (
        len(digests) != payload["artifact_count_total"]
        or len(digests) != payload["artifact_count_verified_sha256"]
        or len(digests) - len(set(digests)) != payload["artifact_count_exact_duplicates"]
        or merkle_root(digests) != payload["merkle_root_sha256"]
    ):
        raise ValueError("Manifest counts or Merkle root mismatch")


def verify_checksums(directory: Path) -> None:
    expected_names = {
        "inventory.rfc8785.json", "inventory.csv", "rename_audit.jsonl",
        "verification_report.txt",
    }
    seen = set()
    for line in (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        expected, name = line.split("  ", 1)
        if name not in expected_names or name in seen or not HASH.fullmatch(expected):
            raise ValueError("Invalid packet checksum list")
        seen.add(name)
        if digest_file(directory / name)[0] != expected:
            raise ValueError(f"Packet checksum mismatch: {name}")
    if seen != expected_names:
        raise ValueError("Incomplete packet checksum list")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("run", help="Verify inventory; default is dry-run")
    create.add_argument("inventory", type=Path)
    create.add_argument("--output", required=True, type=Path)
    modes = create.add_mutually_exclusive_group()
    modes.add_argument("--apply", action="store_true", help="Explicitly allow filename normalization")
    modes.add_argument("--dry-run", action="store_true")
    create.add_argument("--include-sealed", action="store_true")
    create.add_argument("--sealed-root", action="append", default=[], type=Path)
    check = commands.add_parser("verify", help="Recheck packet AND original source bytes")
    check.add_argument("packet", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == "run":
            run(args.inventory, args.output, apply=args.apply,
                include_sealed=args.include_sealed, sealed_roots=args.sealed_root)
        else:
            verify_checksums(args.packet)
            verify_manifest(args.packet / "inventory.rfc8785.json")
            print("Packet checksums and included source bytes verified")
    except (OSError, ValueError, TypeError, KeyError, rfc8785.CanonicalizationError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
