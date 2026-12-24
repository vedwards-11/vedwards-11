#!/usr/bin/env python3
"""Revalidate, snapshot, and optionally archive real evidence with verified retention."""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from mcp_jcs_audit_validator import parse_timestamp, validate_mcp_ndjson


def aws_json(region: str, *args: str) -> dict:
    try:
        result = subprocess.run(["aws", "--region", region, "--no-cli-pager", *args,
                                 "--output", "json"], check=True, capture_output=True, text=True)
        return json.loads(result.stdout)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip()
        if detail:
            raise ValueError(f"AWS CLI {' '.join(args[:2])} failed: {detail}") from exc
        raise ValueError(f"AWS CLI {' '.join(args[:2])} failed") from exc


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    directory_fd = os.open(str(path), flags)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def save_receipt(receipt_path: Path, receipt: dict) -> None:
    temporary = receipt_path.with_name(
        f".{receipt_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, receipt_path)
        fsync_directory(receipt_path.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


def archive(args: argparse.Namespace) -> None:
    if args.receipt.exists():
        raise ValueError("Choose a new receipt path; never overwrite an archival receipt")
    with tempfile.TemporaryDirectory(prefix="mcp-evidence-") as temp:
        snapshot = Path(temp)
        for name, source in (("audit.ndjson", args.input), ("pinned.json", args.manifest)):
            shutil.copyfile(source, snapshot / name)
        report = validate_mcp_ndjson(
            snapshot / "audit.ndjson", snapshot / "pinned.json",
            expected_final_hash=args.expected_final_hash,
            expected_event_count=args.expected_event_count)
        if not report["passed"] or not report["checkpoint_verified"]:
            raise ValueError("Fresh validation and trusted checkpoint must pass before archival")
        (snapshot / "validation.json").write_text(json.dumps(report, indent=2) + "\n")
        targets = sorted(snapshot.iterdir())
        checksums = {p.name: sha256_file(p) for p in targets}
        (snapshot / "siem_audit_suite.sha256").write_text(
            "".join(f"{digest}  {name}\n" for name, digest in checksums.items()))
        targets.append(snapshot / "siem_audit_suite.sha256")
        if not args.execute:
            print("DRY RUN: validated snapshot; no AWS calls or uploads")
            return
        if args.accept_irreversible_compliance != "I_ACCEPT_IRREVERSIBLE_COMPLIANCE":
            raise ValueError("Explicit irreversible COMPLIANCE acknowledgement required")
        if not all((args.region, args.account, args.bucket, args.prefix, args.retention_until)):
            raise ValueError("Explicit region, account, bucket, unique prefix and retention required")
        retention = parse_timestamp(args.retention_until)
        if retention <= datetime.now(timezone.utc):
            raise ValueError("Retention must be in the future")
        with (snapshot / "audit.ndjson").open(encoding="utf-8") as stream:
            for line in stream:
                if line.strip() and json.loads(line)["event_id"].startswith("synthetic-"):
                    raise ValueError("Bundled synthetic evidence cannot be archived to AWS")
        identity = aws_json(args.region, "sts", "get-caller-identity")
        partition = "aws-us-gov" if args.region.startswith("us-gov-") else "aws"
        if identity["Account"] != args.account or identity["Arn"].split(":")[1] != partition:
            raise ValueError("AWS identity account or partition mismatch")
        common = ("--bucket", args.bucket, "--expected-bucket-owner", args.account)
        lock = aws_json(args.region, "s3api", "get-object-lock-configuration", *common)
        versioning = aws_json(args.region, "s3api", "get-bucket-versioning", *common)
        if lock["ObjectLockConfiguration"].get("ObjectLockEnabled") != "Enabled" or versioning.get("Status") != "Enabled":
            raise ValueError("Bucket Object Lock and versioning must be enabled")
        receipt = {"complete": False, "bucket": args.bucket, "prefix": args.prefix,
                   "region": args.region, "objects": []}
        # Persist each result immediately, including partial success on failure.
        with args.receipt.open("x", encoding="utf-8") as receipt_stream:
            json.dump(receipt, receipt_stream, indent=2)
            receipt_stream.write("\n")
            receipt_stream.flush()
            os.fsync(receipt_stream.fileno())
        fsync_directory(args.receipt.parent)
        save_receipt(args.receipt, receipt)
        for path in targets:
            digest = sha256_file(path)
            checksum = base64.b64encode(bytes.fromhex(digest)).decode()
            key = args.prefix.rstrip("/") + "/" + path.name
            uploaded = aws_json(args.region, "s3api", "put-object", *common,
                                "--key", key, "--body", str(path),
                                "--if-none-match", "*", "--checksum-sha256", checksum,
                                "--object-lock-mode", "COMPLIANCE",
                                "--object-lock-retain-until-date", args.retention_until)
            version = uploaded.get("VersionId")
            item = {"key": key, "version_id": version, "checksum_sha256": checksum,
                    "verified": False}
            receipt["objects"].append(item)
            save_receipt(args.receipt, receipt)
            if not version:
                raise ValueError("Upload returned no version ID")
            head = aws_json(args.region, "s3api", "head-object", *common,
                            "--key", key, "--version-id", version,
                            "--checksum-mode", "ENABLED")
            actual_retention = datetime.fromisoformat(
                head.get("ObjectLockRetainUntilDate", "").replace("Z", "+00:00"))
            if (head.get("ChecksumSHA256") != checksum
                    or head.get("ObjectLockMode") != "COMPLIANCE"
                    or actual_retention != retention or head.get("ContentLength") != path.stat().st_size):
                raise ValueError("Version-specific checksum or retention verification failed")
            item["verified"] = True
            save_receipt(args.receipt, receipt)
        receipt["complete"] = True
        save_receipt(args.receipt, receipt)
        print(f"Verified archive receipt: {args.receipt}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("input", "manifest"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-final-hash", required=True)
    parser.add_argument("--expected-event-count", required=True, type=int)
    parser.add_argument("--receipt", type=Path, default=Path("archive_receipt.json"))
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--accept-irreversible-compliance")
    for name in ("region", "account", "bucket", "prefix", "retention-until"):
        parser.add_argument("--" + name)
    arguments = parser.parse_args()
    try:
        archive(arguments)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(
            2,
            f"Archival failed ({type(exc).__name__}): {exc}\n"
            "Inspect any partial receipt.\n")
