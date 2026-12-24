#!/usr/bin/env python3
"""Summarize explicit gate states; NOT_RUN never counts as finalizable."""
import argparse
import json
from pathlib import Path

REQUIRED = (
    "CBOM_SNAPSHOT", "CBOM_POLICY", "CBOM_SCHEMA", "CBOM_TESTS", "MCP_TESTS",
    "PQC_FIXTURE_TESTS", "OSCAL_SCHEMA",
    "ACVP_REAL", "TLS_LIVE", "CLOUDTRAIL",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checks", type=Path, required=True)
    parser.add_argument("--cbom-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    checks = {}
    for line in args.checks.read_text(encoding="utf-8").splitlines():
        fields = line.split("\t", 2)
        if len(fields) != 3 or fields[0] in checks:
            parser.error("checks file is malformed or contains duplicate gate names")
        checks[fields[0]] = {"status": fields[1], "detail": fields[2]}
    cbom = json.loads(args.cbom_report.read_text(encoding="utf-8"))
    missing = [key for key in REQUIRED if key not in checks]
    ready = (not missing and all(checks[key]["status"] == "PASS" for key in REQUIRED)
             and cbom.get("production_evidence") is True)
    report = {
        "format_version": "1.0",
        "finalizable": ready,
        "scope": "A local gate report is not a digital signature or regulatory attestation.",
        "required_gates": list(REQUIRED),
        "missing_gate_records": missing,
        "checks": checks,
        "cbom_production_evidence": cbom.get("production_evidence") is True,
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Finalizable: {ready}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
