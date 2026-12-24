#!/usr/bin/env python3
"""Generate deterministic, synthetic-only clean and attack streams."""
import argparse
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mcp_jcs_audit_validator import GENESIS_PREV_HASH, sha256_jcs

PACKAGE_HASH = sha256_jcs({"synthetic_package": "1.0"})
SCHEMA_HASH = sha256_jcs({"synthetic_tool": "metadata"})


def make_event(index: int, seconds: float, *, session: str = "synthetic-session-1",
               taint: str = "internal_verified", tool: str = "s3_get_object_metadata") -> dict:
    timestamp = (datetime(2026, 12, 24, 19, tzinfo=timezone.utc)
                 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
    return {
        "approval": {"hitl_required": True, "decision": "APPROVED",
                     "approver_sub": "synthetic:approver",
                     "justification_hash": sha256_jcs({"synthetic": "approval"}),
                     "timestamp_utc": timestamp},
        "caller": {"sub": "synthetic:agent", "client_id": "synthetic-client",
                   "session_id": session, "auth_iss": "https://idp.invalid",
                   "role_evaluated_at_call": "synthetic-readonly", "token_aud_verified": True},
        "event_id": f"synthetic-event-{index:04d}",
        "event_type": "mcp.tool.invocation",
        "mcp_server": {"server_id": "synthetic-readonly-mcp",
                       "package_digest_sha256": PACKAGE_HASH,
                       "schema_hash_sha256": SCHEMA_HASH},
        "provenance": {"prev_event_hash": GENESIS_PREV_HASH, "hash_alg": "SHA-256",
                       "canon_alg": "RFC8785-JCS"},
        "request": {"tool_name": tool, "taint_source": taint,
                    "args_redacted_sha256": sha256_jcs({"synthetic": "arguments"})},
        "response": {"status": "OK", "bytes_out": 100, "duration_ms": 10},
        "schema_version": "1.0.0", "timestamp_utc": timestamp,
    }


def chain(events: list[dict]) -> list[dict]:
    events = copy.deepcopy(events)
    previous = GENESIS_PREV_HASH
    for event in events:
        event["provenance"]["prev_event_hash"] = previous
        previous = sha256_jcs(event)
    return events


def generate(directory: Path) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    clean = chain([make_event(1, 0), make_event(2, 20), make_event(3, 61)])
    attack = chain([make_event(1, 0, taint="web_fetch", tool="web_fetch"),
                    make_event(2, 60, tool="http_post")])
    for filename, events in (("mcp_staging_audit.ndjson", clean),
                             ("mcp_exfiltration_attack.ndjson", attack)):
        (directory / filename).write_text(
            "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events),
            encoding="utf-8")
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "components": [{"type": "application", "name": "synthetic-readonly-mcp",
                        "version": "1.0", "hashes": [{"alg": "SHA-256", "content": PACKAGE_HASH}],
                        "properties": [
                            {"name": "mcp.server_id", "value": "synthetic-readonly-mcp"},
                            {"name": "mcp.schema_hash_sha256", "value": SCHEMA_HASH}]}],
    }
    (directory / "synthetic_cyclonedx_sbom.json").write_text(json.dumps(sbom, indent=2) + "\n")
    checkpoint = {"synthetic": True, "expected_event_count": len(clean),
                  "expected_final_hash": sha256_jcs(clean[-1])}
    (directory / "synthetic_checkpoint.json").write_text(json.dumps(checkpoint, indent=2) + "\n")
    return checkpoint


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=Path("output"))
    generate(parser.parse_args().out_dir)
