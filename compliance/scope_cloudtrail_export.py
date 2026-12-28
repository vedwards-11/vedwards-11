#!/usr/bin/env python3
"""Copy the in-window records of a fetched CloudTrail export, recording what was excluded."""

import argparse
from datetime import date
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from audit_pqc_cloudtrail import _unique_object, _utc, _valid_event_source
from fetch_govcloud_cloudtrail import publish_directory

SELECTION_RULE = (
    "Exclude a record only if it has a valid eventSource and a parseable eventTime "
    "outside the inclusive window. Keep every other record, including malformed ones. "
    "Key exchange, bucket, event category and event source are never used to exclude."
)


def load(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)


def verified_records(export):
    """Return the export's records after matching them to the hashed original logs."""
    raw = export.read_bytes()
    document = load(raw)
    records = document.get("Records") if isinstance(document, dict) else None
    if not isinstance(records, list):
        raise ValueError("export must contain a Records list")
    manifest_raw = (export.parent / "sources.json").read_bytes()
    manifest = load(manifest_raw)
    original = []
    for source in manifest["sources"]:
        name = source["file"]
        if Path(name).name != name:
            raise ValueError("source file name must not contain a path")
        data = (export.parent / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != source["sha256"]:
            raise ValueError(f"original log hash mismatch: {name}")
        original.extend(load(gzip.decompress(data))["Records"])
    if original != records:
        raise ValueError("export does not match its original logs")
    return raw, records, manifest_raw, manifest


def position(record, start, end):
    if not isinstance(record, dict) or not _valid_event_source(record.get("eventSource")):
        return "kept"
    event_time = record.get("eventTime")
    if not isinstance(event_time, str):
        return "kept"
    try:
        moment = _utc(event_time)
    except ValueError:
        return "kept"
    return "before" if moment < start else "after" if moment > end else "kept"


def is_bucket_data_event(record, bucket, start, end):
    if not isinstance(record, dict):
        return False
    parameters = record.get("requestParameters")
    if not (record.get("eventSource") == "s3.amazonaws.com"
            and record.get("eventCategory") == "Data"
            and isinstance(parameters, dict) and parameters.get("bucketName") == bucket):
        return False
    try:
        return start <= _utc(record.get("eventTime")) <= end
    except (TypeError, ValueError, AttributeError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path,
                        help="cloudtrail_s3_raw.json, beside its sources.json and original logs")
    parser.add_argument("--start-utc", required=True)
    parser.add_argument("--end-utc", required=True)
    parser.add_argument("--bucket", required=True,
                        help="Bucket whose in-window data events are counted; never a filter")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="New private directory outside the repository")
    args = parser.parse_args()
    try:
        start, end = _utc(args.start_utc), _utc(args.end_utc)
    except ValueError:
        parser.error("start/end timestamps must be ISO-8601 with timezone")
    if start >= end:
        parser.error("start must precede end")
    repository = Path(__file__).resolve().parent.parent
    output = args.output_dir.resolve()
    if output == repository or repository in output.parents:
        parser.error("output directory must be outside the repository")
    if output.exists():
        parser.error("output directory must not already exist")

    raw, records, manifest_raw, manifest = verified_records(args.export)
    first = date.fromisoformat(manifest["delivery_start_date"])
    last = date.fromisoformat(manifest["delivery_end_date"])
    if start.date() < first or end.date() > last:
        raise ValueError("window extends beyond the fetched delivery dates")
    if last <= end.date():
        raise ValueError("fetch at least one delivery date after the window ends")

    kept, excluded = [], {"before": 0, "after": 0}
    for record in records:
        where = position(record, start, end)
        if where == "kept":
            kept.append(record)
        else:
            excluded[where] += 1
    bucket_events = sum(is_bucket_data_event(record, args.bucket, start, end) for record in kept)
    if not bucket_events:
        print(f"ERROR: no in-window data events for bucket {args.bucket}; "
              "this is not evidence for that bucket; no scoped export was published",
              file=sys.stderr)
        return 2
    scoped = (json.dumps({"Records": kept}, indent=2) + "\n").encode("utf-8")
    report = {
        "source_export_sha256": hashlib.sha256(raw).hexdigest(),
        "source_manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "scoped_export_sha256": hashlib.sha256(scoped).hexdigest(),
        "selection_rule": SELECTION_RULE,
        "window_start_utc": start.isoformat().replace("+00:00", "Z"),
        "window_end_utc": end.isoformat().replace("+00:00", "Z"),
        "delivery_start_date": first.isoformat(),
        "delivery_end_date": last.isoformat(),
        "source_record_count": len(records),
        "kept_record_count": len(kept),
        "excluded_before_window_count": excluded["before"],
        "excluded_after_window_count": excluded["after"],
        "bucket": args.bucket,
        "bucket_data_event_count": bucket_events,
        "scope": "Does not prove complete CloudTrail delivery or selector coverage.",
    }

    os.umask(0o077)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    published = False
    try:
        (staging / "cloudtrail_scoped.json").write_bytes(scoped)
        (staging / "scope_record.json").write_text(json.dumps(report, indent=2) + "\n",
                                                   encoding="utf-8")
        publish_directory(staging, output)
        published = True
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}; no scoped export was published", file=sys.stderr)
        sys.exit(1)
