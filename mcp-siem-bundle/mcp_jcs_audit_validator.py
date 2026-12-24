#!/usr/bin/env python3
"""Strict offline MCP audit validation. Findings never include raw event values."""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import rfc8785

GENESIS_PREV_HASH = hashlib.sha256(b"").hexdigest()
HASH = re.compile(r"[0-9a-f]{64}\Z")
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "bearer_token": re.compile(r"\bbearer\s+[A-Za-z0-9._~+/-]+=*", re.I),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b"),
    "credential_assignment": re.compile(
        r'(?i)["\']?(?:aws_secret_access_key|password|client_secret|api_key|'
        r'access_token|refresh_token)["\']?\s*[:=]\s*["\']?(?!\[REDACTED\])[^"\s,}]{8,}'
    ),
}
TAINT_SOURCES = {
    "untrusted_external_doc", "external_email_body", "repo_issue_comment", "web_fetch"
}
OUTBOUND_TOOLS = {
    "http_post", "send_email", "slack_post", "s3_put", "git_push", "write_file"
}
REQUIRED_TOP_LEVEL = {
    "approval", "caller", "event_id", "event_type", "mcp_server", "provenance",
    "request", "response", "schema_version", "timestamp_utc",
}
MAX_LINE_BYTES = 1024 * 1024


def jcs_canonical_bytes(obj: Any) -> bytes:
    return rfc8785.dumps(obj)


def sha256_jcs(obj: Any) -> str:
    return hashlib.sha256(jcs_canonical_bytes(obj)).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite JSON number")


def strict_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)


def load_pinned_manifest(manifest_path: Path) -> dict[str, dict[str, str]]:
    data = strict_json(manifest_path.read_text(encoding="utf-8"))
    return _parse_manifest(data)


def _parse_manifest(data: Any) -> dict[str, dict[str, str]]:
    if isinstance(data, dict):
        rows = list(data.values())
        if any(not isinstance(row, dict) or row.get("server_id") != key
               for key, row in data.items()):
            raise ValueError("Manifest keys must match server IDs")
    elif isinstance(data, list):
        rows = data
    else:
        raise ValueError("Manifest must be an object or array")
    pinned = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Manifest entries must be objects")
        server_id = row.get("server_id")
        if not isinstance(server_id, str) or not server_id.strip() or server_id in pinned:
            raise ValueError("Manifest server IDs must be nonempty and unique")
        for field in ("schema_hash_sha256", "package_digest_sha256"):
            if not isinstance(row.get(field), str) or not HASH.fullmatch(row[field]):
                raise ValueError("Manifest requires valid package and schema SHA-256 hashes")
        pinned[server_id] = row
    if not pinned:
        raise ValueError("Empty pinned manifest is not an allowlist")
    return pinned


def detect_secret_leaks(raw_line: str) -> list[str]:
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(raw_line)]


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Timestamp must use UTC Z")
    return datetime.fromisoformat(value[:-1] + "+00:00").astimezone(timezone.utc)


def _validate_shape(event: Any) -> None:
    if not isinstance(event, dict) or REQUIRED_TOP_LEVEL - event.keys():
        raise ValueError("Missing event fields")
    for field in ("approval", "caller", "mcp_server", "provenance", "request", "response"):
        if not isinstance(event[field], dict):
            raise ValueError("Nested fields must be objects")
    if event["schema_version"] != "1.0.0" or event["event_type"] != "mcp.tool.invocation":
        raise ValueError("Unsupported schema or event type")
    required_strings = {
        "caller": ("sub", "client_id", "session_id", "auth_iss", "role_evaluated_at_call"),
        "mcp_server": ("server_id",),
        "request": ("tool_name", "taint_source"),
    }
    if not isinstance(event["event_id"], str) or not event["event_id"].strip():
        raise ValueError("Missing event ID")
    for section, fields in required_strings.items():
        for field in fields:
            value = event[section].get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError("Missing nonempty identity or request field")
    for section, fields in {
        "provenance": ("prev_event_hash",),
        "mcp_server": ("schema_hash_sha256", "package_digest_sha256"),
        "request": ("args_redacted_sha256",),
    }.items():
        for field in fields:
            value = event[section].get(field)
            if not isinstance(value, str) or not HASH.fullmatch(value):
                raise ValueError("Invalid digest")
    if event["provenance"].get("canon_alg") != "RFC8785-JCS" or event["provenance"].get("hash_alg") != "SHA-256":
        raise ValueError("Unsupported provenance algorithms")
    if type(event["caller"].get("token_aud_verified")) is not bool:
        raise ValueError("Audience verification must be boolean")
    if type(event["approval"].get("hitl_required")) is not bool:
        raise ValueError("HITL requirement must be boolean")
    parse_timestamp(event["timestamp_utc"])


def validate_mcp_ndjson(
    ndjson_path: Path,
    manifest_path: Path | None = None,
    expected_genesis_prev_hash: str = GENESIS_PREV_HASH,
    *,
    expected_final_hash: str | None = None,
    expected_event_count: int | None = None,
) -> dict[str, Any]:
    if not HASH.fullmatch(expected_genesis_prev_hash):
        raise ValueError("Invalid genesis hash")
    if expected_final_hash is not None and not HASH.fullmatch(expected_final_hash):
        raise ValueError("Invalid final hash")
    if expected_event_count is not None and expected_event_count < 1:
        raise ValueError("Expected count must be positive")
    findings: list[dict[str, Any]] = []

    def finding(line: int, code: str, detail: str, severity: str = "critical") -> None:
        findings.append({"line": line, "code": "SIG-SIEM-" + code,
                         "severity": severity, "detail": detail})

    pinned = {}
    manifest_digest = None
    if manifest_path is None:
        finding(0, "MANIFEST-INVALID", "A pinned manifest is required")
    else:
        try:
            manifest_bytes = manifest_path.read_bytes()
            pinned = _parse_manifest(strict_json(manifest_bytes.decode("utf-8")))
            manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
        except (OSError, UnicodeError, ValueError, RecursionError):
            finding(0, "MANIFEST-INVALID", "Pinned manifest is unreadable or invalid")
    total = unparsed = 0
    prev_digest = expected_genesis_prev_hash
    seen_ids: set[str] = set()
    last_timestamp: datetime | None = None
    tainted_reads: dict[tuple[str, str, str], tuple[datetime, int]] = {}
    taint_expiry_heap: list[tuple[datetime, int, tuple[str, str, str]]] = []
    input_digest = hashlib.sha256()
    with ndjson_path.open("rb") as stream:
        line_no = 0
        while True:
            raw = stream.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            line_no += 1
            input_digest.update(raw)
            if len(raw) > MAX_LINE_BYTES:
                while not raw.endswith(b"\n"):
                    raw = stream.readline(MAX_LINE_BYTES + 1)
                    input_digest.update(raw)
                    if not raw:
                        break
                total += 1
                unparsed += 1
                finding(line_no, "RECORD-TOO-LARGE", "Record exceeds 1 MiB")
                continue
            if not raw.strip():
                continue
            total += 1
            replacement_decoded = raw.decode("utf-8", "replace")
            leaks = set(detect_secret_leaks(replacement_decoded))
            try:
                text = raw.decode("utf-8")
                leaks.update(detect_secret_leaks(text))
                event = strict_json(text)
                for value in _strings(event):
                    leaks.update(detect_secret_leaks(value))
                leaks.update(detect_secret_leaks(
                    json.dumps(event, ensure_ascii=False, separators=(",", ":"))
                ))
                digest = sha256_jcs(event)
            except (UnicodeError, ValueError, RecursionError, rfc8785.CanonicalizationError):
                unparsed += 1
                finding(line_no, "MALFORMED-JSON", "Invalid JSON or noncanonicalizable value", "high")
                if leaks:
                    finding(line_no, "SECRET-LEAK", "Unredacted patterns: " + ", ".join(sorted(leaks)))
                continue
            if leaks:
                finding(line_no, "SECRET-LEAK", "Unredacted patterns: " + ", ".join(sorted(leaks)))
            # Advance on every canonicalizable record, including schema-invalid records.
            previous = prev_digest
            prev_digest = digest
            try:
                _validate_shape(event)
            except (ValueError, TypeError, OverflowError):
                finding(line_no, "SCHEMA-INVALID", "Invalid event schema or field type", "high")
                continue
            if event["provenance"]["prev_event_hash"] != previous:
                finding(line_no, "CHAIN-BROKEN", "Previous event hash does not match")
            if event["event_id"] in seen_ids:
                finding(line_no, "REPLAY", "Duplicate event ID")
            seen_ids.add(event["event_id"])
            timestamp = parse_timestamp(event["timestamp_utc"])
            if last_timestamp is not None and timestamp < last_timestamp:
                finding(line_no, "TIME-ORDER", "Event timestamps are not monotonic")
            last_timestamp = max(timestamp, last_timestamp) if last_timestamp else timestamp
            if event["caller"]["token_aud_verified"] is not True:
                finding(line_no, "AUTH-BYPASS", "OAuth audience verification is false")
            approval = event["approval"]
            if approval["hitl_required"]:
                valid_approval = (
                    approval.get("decision") == "APPROVED"
                    and isinstance(approval.get("approver_sub"), str)
                    and bool(approval["approver_sub"].strip())
                    and isinstance(approval.get("justification_hash"), str)
                    and HASH.fullmatch(approval["justification_hash"])
                )
                try:
                    approved_at = parse_timestamp(approval.get("timestamp_utc"))
                    valid_approval = valid_approval and approved_at <= timestamp
                except (ValueError, TypeError, OverflowError):
                    valid_approval = False
                if not valid_approval:
                    finding(line_no, "HITL-BYPASS", "Required approval is absent, denied, or invalid")
            server = event["mcp_server"]
            if pinned:
                baseline = pinned.get(server["server_id"])
                if baseline is None:
                    finding(line_no, "MCP-UNAPPROVED", "Server is absent from pinned manifest")
                else:
                    for field, code in (("schema_hash_sha256", "MCP-DRIFT"),
                                        ("package_digest_sha256", "PACKAGE-DRIFT")):
                        if server[field] != baseline[field]:
                            finding(line_no, code, "Runtime digest differs from pinned baseline")
            caller, request = event["caller"], event["request"]
            session = (caller["sub"], caller["client_id"], caller["session_id"])
            # Expire one heap entry at a time instead of rebuilding every session.
            while taint_expiry_heap:
                read_timestamp, line, expired_session = taint_expiry_heap[0]
                if (last_timestamp - read_timestamp).total_seconds() <= 60:
                    break
                heapq.heappop(taint_expiry_heap)
                if tainted_reads.get(expired_session) == (read_timestamp, line):
                    tainted_reads.pop(expired_session, None)
            prior = tainted_reads.get(session)
            tool = request["tool_name"].split(".")[-1].split("/")[-1]
            if tool in OUTBOUND_TOOLS and prior is not None:
                delta = (timestamp - prior[0]).total_seconds()
                if 0 <= delta <= 60:
                    finding(line_no, "EXFIL-CHAIN",
                            f"Untrusted read at line {prior[1]} followed by outbound/write within 60s")
            if request["taint_source"] in TAINT_SOURCES and tool not in OUTBOUND_TOOLS:
                tainted_reads[session] = (timestamp, line_no)
                heapq.heappush(taint_expiry_heap,
                               (timestamp, line_no, session))
    if not total:
        finding(0, "EMPTY-STREAM", "No audit events")
    if expected_final_hash is not None and prev_digest != expected_final_hash:
        finding(0, "FINAL-HASH", "Final hash differs from independently trusted checkpoint")
    if expected_event_count is not None and total != expected_event_count:
        finding(0, "EVENT-COUNT", "Event count differs from independently trusted checkpoint")
    return {
        "total_events": total, "unparsed_pct": round(unparsed / total * 100, 4) if total else 0,
        "input_sha256": input_digest.hexdigest(),
        "manifest_sha256": manifest_digest,
        "final_chain_hash": prev_digest, "finding_count": len(findings),
        "passed": not findings, "findings": findings,
        "checkpoint_verified": expected_final_hash is not None and expected_event_count is not None and not findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-final-hash")
    parser.add_argument("--expected-event-count", type=int)
    args = parser.parse_args()
    try:
        report = validate_mcp_ndjson(args.input, args.manifest,
                                    expected_final_hash=args.expected_final_hash,
                                    expected_event_count=args.expected_event_count)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Validation could not run: {type(exc).__name__}\n")
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Events: {report['total_events']}; findings: {report['finding_count']}; passed: {report['passed']}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
