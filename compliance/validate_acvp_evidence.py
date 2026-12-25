#!/usr/bin/env python3
"""Verify JUnit completeness and all five pinned ACVP vector families."""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

EXPECTED_TESTS = {
    "test_fips203_ml_kem_keygen",
    "test_fips203_ml_kem_encap_decap",
    "test_fips204_ml_dsa_keygen",
    "test_fips204_ml_dsa_siggen",
    "test_fips204_ml_dsa_sigver",
}
EXPECTED_FOLDERS = {
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
}
HEX = re.compile(r"[0-9a-f]{64}\Z")


def validate(junit: Path, pins: Path, adapter_report: Path) -> dict:
    findings = []
    try:
        root = ET.parse(junit).getroot()
        cases = root.findall(".//testcase")
    except (OSError, ET.ParseError):
        return {"passed": False, "findings": ["JUnit XML is missing or malformed"]}
    names = [case.attrib.get("name", "") for case in cases]
    if set(names) != EXPECTED_TESTS or len(names) != len(EXPECTED_TESTS):
        findings.append("JUnit must contain each of the five distinct FIPS 203/204 tests")
    if any(case.find("failure") is not None or case.find("error") is not None
           or case.find("skipped") is not None for case in cases):
        findings.append("JUnit contains failed, errored or skipped tests")
    try:
        report = json.loads(pins.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {"passed": False, "findings": findings + ["Vector digest report is missing or malformed"]}
    vector_hashes = report.get("vector_sha256")
    if not isinstance(vector_hashes, dict):
        findings.append("Vector digest report has no vector_sha256 mapping")
        vector_hashes = {}
    for folder in EXPECTED_FOLDERS:
        for filename in ("prompt.json", "expectedResults.json"):
            if not any(path.replace("\\", "/").endswith(f"{folder}/{filename}")
                       and isinstance(digest, str) and HEX.fullmatch(digest)
                       for path, digest in vector_hashes.items()):
                findings.append(f"Missing pinned digest: {folder}/{filename}")
    if not isinstance(report.get("pin_manifest_sha256"), str) or not HEX.fullmatch(
            report["pin_manifest_sha256"]):
        findings.append("Pin manifest digest is missing or invalid")
    try:
        adapter = json.loads(adapter_report.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {
            "passed": False,
            "test_case_count": len(cases),
            "vector_file_count": len(vector_hashes),
            "pin_manifest_sha256": report.get("pin_manifest_sha256"),
            "findings": findings + ["Production adapter identity report is missing or malformed"],
            "scope": "JUnit completeness and input digests do not independently certify a crypto implementation",
        }
    if (not isinstance(adapter, dict)
            or not isinstance(adapter.get("module"), str)
            or not adapter["module"]
            or not isinstance(adapter.get("factory"), str)
            or not adapter["factory"]
            or not isinstance(adapter.get("source_file"), str)
            or not adapter["source_file"]
            or not isinstance(adapter.get("source_sha256"), str)
            or not HEX.fullmatch(adapter["source_sha256"])):
        findings.append("Production adapter identity report is incomplete")
    return {
        "passed": not findings,
        "test_case_count": len(cases),
        "vector_file_count": len(vector_hashes),
        "pin_manifest_sha256": report.get("pin_manifest_sha256"),
        "adapter_module": adapter.get("module") if isinstance(adapter, dict) else None,
        "adapter_source_sha256": adapter.get("source_sha256") if isinstance(adapter, dict) else None,
        "findings": findings,
        "scope": "JUnit completeness and input digests do not independently certify a crypto implementation",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--adapter-report", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = validate(args.junit, args.pins, args.adapter_report)
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
