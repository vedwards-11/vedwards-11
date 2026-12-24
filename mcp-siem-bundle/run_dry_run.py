#!/usr/bin/env python3
"""Run the complete local synthetic pipeline. Never calls AWS."""
import argparse
import hashlib
import json
from pathlib import Path

from build_mcp_pinned_schemas import build_pinned_schemas
from generate_synthetic_staging import generate
from mcp_jcs_audit_validator import validate_mcp_ndjson


def run(directory: Path) -> None:
    checkpoint = generate(directory)
    manifest = directory / "mcp_pinned_schemas.json"
    build_pinned_schemas(directory / "synthetic_cyclonedx_sbom.json",
                        directory / "mcp_pinned_schemas.csv", manifest)
    clean = validate_mcp_ndjson(directory / "mcp_staging_audit.ndjson", manifest,
                              expected_final_hash=checkpoint["expected_final_hash"],
                              expected_event_count=checkpoint["expected_event_count"])
    attack = validate_mcp_ndjson(directory / "mcp_exfiltration_attack.ndjson", manifest)
    for filename, report in (("mcp_jcs_validation_report.json", clean),
                             ("mcp_attack_validation_report.json", attack)):
        (directory / filename).write_text(json.dumps(report, indent=2) + "\n")
    if not clean["passed"] or not clean["checkpoint_verified"]:
        raise RuntimeError("Synthetic clean stream failed")
    if attack["passed"] or {f["code"] for f in attack["findings"]} != {"SIG-SIEM-EXFIL-CHAIN"}:
        raise RuntimeError("Synthetic attack did not produce exactly the exfiltration finding")
    targets = sorted(path for path in directory.iterdir()
                     if path.is_file() and path.name != "siem_audit_suite.sha256")
    (directory / "siem_audit_suite.sha256").write_text("".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in targets))
    print("DRY RUN PASS: clean checkpoint verified; 60s attack detected; no AWS calls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=Path("output"))
    run(parser.parse_args().out_dir)
