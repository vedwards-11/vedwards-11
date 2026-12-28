#!/usr/bin/env python3
"""Retrieve a scoped set of GovCloud CloudTrail logs without filtering records."""

import argparse
import ctypes
import errno
import gzip
import hashlib
import json
import os
import shutil
import tempfile
from datetime import date, timedelta
from pathlib import Path
import re
import subprocess
import sys


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def publish_directory(source, destination):
    if os.name == "nt":
        os.rename(source, destination)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux"):
        at_fdcwd, rename_noreplace = -100, 1
        rename = getattr(libc, "renameat2", None)
        arguments = (at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(destination),
                     rename_noreplace)
    elif sys.platform == "darwin":
        rename_excl = 4
        rename = getattr(libc, "renamex_np", None)
        arguments = (os.fsencode(source), os.fsencode(destination), rename_excl)
    else:
        rename = None
    if rename is None:
        raise OSError(errno.ENOTSUP, "atomic no-replace directory rename is unavailable")
    if rename(*arguments) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(destination))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--caller-account", required=True)
    parser.add_argument("--bucket-owner", required=True)
    parser.add_argument("--trail-prefix", required=True,
                        help="Prefix through CloudTrail/us-gov-west-1, without a leading slash")
    parser.add_argument("--start-date", type=date.fromisoformat, required=True)
    parser.add_argument("--end-date", type=date.fromisoformat, required=True)
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="New private directory outside the repository")
    args = parser.parse_args()

    for account in (args.caller_account, args.bucket_owner):
        if not re.fullmatch(r"[0-9]{12}", account):
            parser.error("account IDs must be 12 digits")
    if args.start_date > args.end_date:
        parser.error("start date must not follow end date")
    prefix = args.trail_prefix
    if (prefix.startswith("/") or "//" in prefix
            or not prefix.endswith("/CloudTrail/us-gov-west-1")):
        parser.error("trail prefix must end in /CloudTrail/us-gov-west-1")
    repository = Path(__file__).resolve().parent.parent
    output = args.output_dir.resolve()
    if output == repository or repository in output.parents:
        parser.error("output directory must be outside the repository")
    if output.exists():
        parser.error("output directory must not already exist")

    env = os.environ.copy()
    env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = "true"
    env["AWS_PAGER"] = ""
    env["AWS_CLI_AUTO_PROMPT"] = "off"
    base = ["aws", "--profile", "techsavvy-govcloud", "--region", "us-gov-west-1"]

    def aws_json(*arguments):
        result = subprocess.run(base + list(arguments) + ["--output", "json"],
                                check=True, stdout=subprocess.PIPE, env=env)
        return json.loads(result.stdout, object_pairs_hook=unique_keys)

    identity = aws_json("sts", "get-caller-identity")
    if (identity.get("Account") != args.caller_account
            or not identity.get("Arn", "").startswith(f"arn:aws-us-gov:")):
        raise ValueError("caller is not the expected GovCloud account")
    location = aws_json("s3api", "get-bucket-location", "--bucket", args.bucket,
                        "--expected-bucket-owner", args.bucket_owner)
    if location.get("LocationConstraint") != "us-gov-west-1":
        raise ValueError("trail bucket is not in us-gov-west-1")

    keys = []
    current = args.start_date
    while current <= args.end_date:
        day_prefix = f"{prefix}/{current:%Y/%m/%d}/"
        listing = aws_json("s3api", "list-objects-v2", "--bucket", args.bucket,
                           "--prefix", day_prefix, "--expected-bucket-owner",
                           args.bucket_owner)
        keys.extend(item["Key"] for item in listing.get("Contents", [])
                    if item["Key"].endswith(".json.gz"))
        current += timedelta(days=1)
    if not keys:
        raise ValueError("no CloudTrail log files found for the requested delivery dates")

    os.umask(0o077)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    os.chmod(staging, 0o700)
    published = False
    record_count = 0
    sources = []
    combined_temp = staging / ".cloudtrail_s3_raw.json.tmp"
    try:
        with combined_temp.open("w", encoding="utf-8") as combined:
            combined.write('{"Records": [\n')
            first_record = True
            for index, key in enumerate(keys):
                local = staging / f"source-{index:06d}.json.gz"
                aws_json("s3api", "get-object", "--bucket", args.bucket, "--key", key,
                         "--expected-bucket-owner", args.bucket_owner, str(local))
                raw = local.read_bytes()
                document = json.loads(gzip.decompress(raw), object_pairs_hook=unique_keys)
                if not isinstance(document, dict) or not isinstance(document.get("Records"), list):
                    raise ValueError(f"invalid CloudTrail Records in {local.name}")
                for record in document["Records"]:
                    if not first_record:
                        combined.write(",\n")
                    json.dump(record, combined, indent=2)
                    first_record = False
                    record_count += 1
                sources.append({"key": key, "file": local.name,
                                "sha256": hashlib.sha256(raw).hexdigest()})
            combined.write("\n]}\n")
            combined.flush()
            os.fsync(combined.fileno())

        manifest = {
            "bucket": args.bucket, "bucket_owner": args.bucket_owner,
            "caller_account": args.caller_account, "region": "us-gov-west-1",
            "delivery_start_date": args.start_date.isoformat(),
            "delivery_end_date": args.end_date.isoformat(), "sources": sources,
        }
        manifest_temp = staging / ".sources.json.tmp"
        with manifest_temp.open("w", encoding="utf-8") as manifest_file:
            json.dump(manifest, manifest_file, indent=2)
            manifest_file.write("\n")
            manifest_file.flush()
            os.fsync(manifest_file.fileno())
        os.replace(manifest_temp, staging / "sources.json")
        os.replace(combined_temp, staging / "cloudtrail_s3_raw.json")
        publish_directory(staging, output)
        published = True
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)
    print(f"Retrieved {len(keys)} original logs and {record_count} unfiltered records into {output}")
    print("Delivery dates do not establish event-time coverage or complete trail delivery.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}; no completed export is asserted", file=sys.stderr)
        sys.exit(1)
