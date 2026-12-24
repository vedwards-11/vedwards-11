#!/usr/bin/env python3
"""Audit CloudTrail TLS key-exchange coverage for one explicitly scoped service."""
from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
import json
import re
import sys
from pathlib import Path
from typing import Any

APPROVED_PQ_GROUPS = {"X25519MLKEM768"}


class DuplicateJSONKeyError(ValueError):
    pass


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _malformed_record() -> dict[str, bool]:
    return {"_malformedCloudTrailEvent": True}


def _valid_event_source(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def cloudtrail_records(value: Any):
    if isinstance(value, dict):
        if "Records" in value and isinstance(value.get("Records"), list):
            for record in value["Records"]:
                yield from cloudtrail_records(record)
            return
        if isinstance(value.get("Events"), list):
            for event in value["Events"]:
                if isinstance(event, dict) and "CloudTrailEvent" in event:
                    if not isinstance(event["CloudTrailEvent"], str):
                        yield {"_malformedCloudTrailEvent": True}
                        continue
                    try:
                        yield from cloudtrail_records(
                            json.loads(event["CloudTrailEvent"], object_pairs_hook=_unique_object)
                        )
                    except (json.JSONDecodeError, DuplicateJSONKeyError):
                        yield _malformed_record()
                else:
                    yield from cloudtrail_records(event)
            return
        if "Records" in value or "Events" in value:
            yield _malformed_record()
            return
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from cloudtrail_records(item)
    else:
        yield _malformed_record()


def _utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs timezone")
    return parsed.astimezone(timezone.utc)


def audit(path: Path, expected_source: str, start: datetime, end: datetime) -> dict[str, Any]:
    if start >= end:
        return {"passed": False, "error": "start must precede end"}
    if not _valid_event_source(expected_source):
        return {"passed": False, "error": "event source must be a non-empty string"}
    try:
        raw = path.read_bytes()
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError, DuplicateJSONKeyError) as exc:
        return {"passed": False, "error": f"Cannot read CloudTrail JSON: {type(exc).__name__}"}
    all_records = [
        row if row.get("_malformedCloudTrailEvent") is True or _valid_event_source(row.get("eventSource"))
        else _malformed_record()
        for row in cloudtrail_records(document)
        if isinstance(row, dict)
    ]
    malformed = sum(row.get("_malformedCloudTrailEvent") is True for row in all_records)
    scoped = [row for row in all_records if row.get("eventSource") == expected_source]
    pq, classical, unknown = 0, 0, 0
    outside_window = 0
    for row in scoped:
        try:
            event_time = _utc(row.get("eventTime", ""))
        except (TypeError, ValueError):
            unknown += 1
            continue
        if not start <= event_time <= end:
            outside_window += 1
            continue
        tls = row.get("tlsDetails")
        key_exchange = tls.get("keyExchange") if isinstance(tls, dict) else None
        if not isinstance(key_exchange, str) or not key_exchange.strip():
            unknown += 1
        elif re.sub(r"[^A-Za-z0-9]", "", key_exchange).upper() in APPROVED_PQ_GROUPS:
            pq += 1
        else:
            classical += 1
    passed = (bool(scoped) and classical == 0 and unknown == 0
              and outside_window == 0 and malformed == 0)
    return {
        "passed": passed,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "expected_event_source": expected_source,
        "scoped_event_count": len(scoped),
        "hybrid_or_pq_key_exchange_count": pq,
        "classical_key_exchange_count": classical,
        "missing_or_unknown_key_exchange_count": unknown,
        "outside_requested_window_count": outside_window,
        "out_of_scope_event_count": len(all_records) - len(scoped),
        "malformed_event_count": malformed,
        "window_start_utc": start.isoformat().replace("+00:00", "Z"),
        "window_end_utc": end.isoformat().replace("+00:00", "Z"),
        "coverage": "full" if scoped and not unknown and not malformed else "incomplete",
        "scope": "only events in the supplied export; not proof of complete CloudTrail delivery",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cloudtrail_json", type=Path)
    parser.add_argument("--event-source", default="s3.amazonaws.com")
    parser.add_argument("--start-utc", required=True)
    parser.add_argument("--end-utc", required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        start, end = _utc(args.start_utc), _utc(args.end_utc)
    except ValueError:
        parser.error("start/end timestamps must be ISO-8601 with timezone")
    result = audit(args.cloudtrail_json, args.event_source, start, end)
    text = json.dumps(result, indent=2)
    if args.report:
        args.report.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
