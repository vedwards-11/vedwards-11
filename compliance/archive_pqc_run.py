#!/usr/bin/env python3
"""Upload a complete, verified PQC evidence snapshot with explicit S3 retention."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import tempfile as temp_module
import re
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from write_pqc_run_status import REQUIRED

RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}\Z")
ACCOUNT = re.compile(r"[0-9]{12}\Z")
ACK = "I_ACCEPT_IRREVERSIBLE_COMPLIANCE"


def aws_json(profile: str, region: str, *args: str) -> dict:
    try:
        proc = subprocess.run(
            ["aws", "--profile", profile, "--region", region, "--no-cli-pager",
             *args, "--output", "json"],
            check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        detail = _exception_detail(exc)
        raise ValueError(f"AWS CLI failed: {detail}") from exc
    value = json.loads(proc.stdout)
    if not isinstance(value, dict):
        raise ValueError("Unexpected AWS CLI response")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_manifest(run_dir: Path) -> list[Path]:
    manifest = run_dir / "pqc_verification_suite.sha256"
    listed: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not match or match[2] in listed:
            raise ValueError("Evidence checksum manifest is malformed")
        listed[match[2]] = match[1]
    actual_files = []
    for path in run_dir.iterdir():
        if path.name == manifest.name:
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("Evidence bundle contains a symlink or non-file")
        actual_files.append(path)
    if set(listed) != {path.name for path in actual_files}:
        raise ValueError("Manifest does not cover exactly the evidence files")
    for path in actual_files:
        if sha256_file(path) != listed[path.name]:
            raise ValueError(f"Evidence checksum mismatch: {path.name}")
    return sorted(actual_files, key=lambda item: item.name)


def _utc_z(value: str) -> datetime:
    if not value.endswith("Z"):
        raise ValueError("Retention timestamp must be UTC and end with Z")
    result = datetime.fromisoformat(value[:-1] + "+00:00")
    if result.tzinfo is None:
        raise ValueError("Retention timestamp requires a timezone")
    return result.astimezone(timezone.utc)


def _exception_detail(exc: BaseException) -> str:
    if isinstance(exc, subprocess.CalledProcessError):
        stderr = exc.stderr
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        if isinstance(stderr, str) and stderr.strip():
            return stderr.strip()
    return str(exc) or exc.__class__.__name__


def archive(args: argparse.Namespace) -> None:
    if args.run_dir.is_symlink():
        raise ValueError("Run directory cannot be a symbolic link")
    source_dir = args.run_dir.resolve(strict=True)
    if not source_dir.is_dir():
        raise ValueError("Run directory must be a real directory")
    receipt = args.receipt.resolve()
    if receipt.exists() or receipt.is_relative_to(source_dir):
        raise ValueError("Use a new receipt path outside the evidence directory")
    with tempfile.TemporaryDirectory(prefix="pqc-evidence-snapshot-") as directory:
        snapshot = Path(directory)
        for path in source_dir.iterdir():
            if path.is_symlink() or not path.is_file():
                raise ValueError("Evidence directory contains a symlink or non-file")
            shutil.copyfile(path, snapshot / path.name)
        _archive_snapshot(args, snapshot)


def _archive_snapshot(args: argparse.Namespace, run_dir: Path) -> None:
    if not run_dir.is_dir():
        raise ValueError("Evidence snapshot is not a directory")
    status = json.loads((run_dir / "pqc_finalization_status.json").read_text(encoding="utf-8"))
    if status.get("finalizable") is not True:
        raise ValueError("Verification gates are incomplete; archive is refused")
    required_gates = status.get("required_gates")
    if required_gates != list(REQUIRED):
        raise ValueError("Required-gate status does not match the canonical PQC gate contract")
    for gate in REQUIRED:
        if status.get("checks", {}).get(gate, {}).get("status") != "PASS":
            raise ValueError(f"Required gate is not PASS: {gate}")
    payload = read_manifest(run_dir)

    if args.acknowledgement != ACK:
        raise ValueError("Explicit irreversible-retention acknowledgement is required")
    if not all((args.profile, args.region, args.account, args.bucket, args.prefix,
                args.retain_until, args.receipt)):
        raise ValueError("Explicit profile, region, account, bucket, prefix, retention and receipt required")
    if not args.region.startswith("us-gov-") or not ACCOUNT.fullmatch(args.account):
        raise ValueError("Expected a GovCloud region and 12-digit expected account")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", args.bucket):
        raise ValueError("Invalid S3 bucket name")
    if (args.prefix.startswith("/") or ".." in args.prefix.split("/")
            or not re.fullmatch(r"[A-Za-z0-9._/-]{1,700}", args.prefix)):
        raise ValueError("S3 prefix must be a clean relative object-key prefix")
    if not RUN_ID.fullmatch(args.run_id) or args.run_id in {".", ".."}:
        raise ValueError("Invalid run ID")
    receipt = args.receipt.resolve()
    if receipt.exists() or receipt.is_relative_to(run_dir):
        raise ValueError("Use a new receipt path outside the evidence directory")
    retention = _utc_z(args.retain_until)
    if retention <= datetime.now(timezone.utc):
        raise ValueError("Retention timestamp must be in the future")

    identity = aws_json(args.profile, args.region, "sts", "get-caller-identity")
    arn_parts = identity.get("Arn", "").split(":")
    if (identity.get("Account") != args.account or len(arn_parts) < 6
            or arn_parts[1] != "aws-us-gov"):
        raise ValueError("AWS principal account or partition does not match explicit expectation")
    owner = ("--expected-bucket-owner", args.account)
    lock = aws_json(args.profile, args.region, "s3api", "get-object-lock-configuration",
                    "--bucket", args.bucket, *owner)
    versioning = aws_json(args.profile, args.region, "s3api", "get-bucket-versioning",
                          "--bucket", args.bucket, *owner)
    location = aws_json(args.profile, args.region, "s3api", "get-bucket-location",
                        "--bucket", args.bucket, *owner)
    encryption = aws_json(args.profile, args.region, "s3api", "get-bucket-encryption",
                          "--bucket", args.bucket, *owner)
    if lock.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") != "Enabled":
        raise ValueError("Bucket Object Lock is not enabled")
    if versioning.get("Status") != "Enabled":
        raise ValueError("Bucket versioning is not enabled")
    if location.get("LocationConstraint") != args.region:
        raise ValueError("Bucket location does not match explicit GovCloud region")
    rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
    if not any(rule.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
               in {"AES256", "aws:kms"} for rule in rules):
        raise ValueError("Bucket default server-side encryption is not configured")

    receipt.parent.mkdir(parents=True, exist_ok=True)
    state = {"complete": False, "run_id": args.run_id, "bucket": args.bucket,
             "region": args.region, "prefix": args.prefix, "objects": []}
    receipt_created = False

    def save_receipt() -> None:
        nonlocal receipt_created
        fd, temp_name = temp_module.mkstemp(prefix=receipt.name + ".", suffix=".tmp",
                                             dir=receipt.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(state, stream, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            if receipt_created:
                os.replace(temp_name, receipt)
            else:
                os.link(temp_name, receipt)
                os.unlink(temp_name)
                receipt_created = True
            directory_fd = os.open(receipt.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except FileExistsError:
            os.unlink(temp_name)
            raise ValueError("Archive receipt path already exists")
        except BaseException:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
            raise

    save_receipt()

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="pqc-evidence-", suffix=".tar.gz",
                                         dir=receipt.parent, delete=False) as temp:
            temp_path = Path(temp.name)
        with tarfile.open(temp_path, "w:gz") as archive_file:
            for path in payload:
                archive_file.add(path, arcname=path.name, recursive=False)
            archive_file.add(run_dir / "pqc_verification_suite.sha256",
                             arcname="pqc_verification_suite.sha256", recursive=False)
        digest = hashlib.sha256()
        with temp_path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        checksum = base64.b64encode(digest.digest()).decode("ascii")
        key = f"{args.prefix.rstrip('/')}/{args.run_id}/pqc-evidence.tar.gz"
        state["objects"].append({"key": key, "version_id": None,
                                 "sha256_base64": checksum, "verified": False,
                                 "upload_attempted": True})
        save_receipt()
        uploaded = aws_json(
            args.profile, args.region, "s3api", "put-object",
            "--bucket", args.bucket, *owner, "--key", key, "--body", str(temp_path),
            "--if-none-match", "*", "--checksum-algorithm", "SHA256",
            "--checksum-sha256", checksum, "--object-lock-mode", "COMPLIANCE",
            "--object-lock-retain-until-date", args.retain_until)
        version = uploaded.get("VersionId")
        entry = state["objects"][0]
        entry["version_id"] = version
        save_receipt()
        if not isinstance(version, str) or not version:
            raise ValueError("S3 put-object returned no version ID; inspect bucket before retry")
        head = aws_json(args.profile, args.region, "s3api", "head-object",
                        "--bucket", args.bucket, *owner, "--key", key,
                        "--version-id", version, "--checksum-mode", "ENABLED")
        observed_retention = head.get("ObjectLockRetainUntilDate", "")
        observed_time = datetime.fromisoformat(observed_retention.replace("Z", "+00:00"))
        if (head.get("ChecksumSHA256") != checksum
                or head.get("ObjectLockMode") != "COMPLIANCE"
                or head.get("ServerSideEncryption") not in {"AES256", "aws:kms"}
                or observed_time != retention
                or head.get("ContentLength") != temp_path.stat().st_size):
            raise ValueError("Uploaded object checksum, size or retention did not verify")
        try:
            hold = aws_json(
                args.profile, args.region, "s3api", "get-object-legal-hold",
                "--bucket", args.bucket, *owner, "--key", key,
                "--version-id", version,
            )
        except ValueError as exc:
            cause = exc.__cause__
            if (not isinstance(cause, subprocess.CalledProcessError)
                    or not re.match(
                        r"\s*An error occurred \(NoSuchObjectLockConfiguration\) "
                        r"when calling the GetObjectLegalHold operation:",
                        _exception_detail(cause))):
                raise
            hold = {"LegalHold": {"Status": "OFF"}}
        legal_hold = hold.get("LegalHold")
        hold_status = legal_hold.get("Status") if isinstance(legal_hold, dict) else None
        if not isinstance(hold_status, str) or hold_status not in {"ON", "OFF"}:
            raise ValueError("Legal-hold status could not be verified")

        entry["sha256_hex"] = base64.b64decode(checksum, validate=True).hex()
        entry["retention_mode"] = head["ObjectLockMode"]
        entry["retain_until"] = observed_retention
        entry["legal_hold_status"] = hold_status
        entry["verified"] = True
        state["complete"] = True
        save_receipt()
        print(f"Archive verified. Preserve receipt independently: {receipt}")
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--account", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--retain-until", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--acknowledgement", required=True)
    args = parser.parse_args()
    try:
        archive(args)
    except (OSError, ValueError, KeyError, json.JSONDecodeError,
            subprocess.CalledProcessError, tarfile.TarError) as exc:
        detail = _exception_detail(exc)
        parser.exit(
            2,
            f"Archive failed ({type(exc).__name__}: {detail}); "
            "inspect the receipt and remote versions.\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
