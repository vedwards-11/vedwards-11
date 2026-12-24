#!/usr/bin/env python3
"""Merge proposed control descriptions into an existing component definition, not an SSP."""
import argparse
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from mcp_jcs_audit_validator import strict_json

CONTROL_DESCRIPTIONS = {
    "ac-3": "Proposed: evaluate authorization at each MCP invocation.",
    "ac-6": "Proposed: restrict connector credentials to least privilege.",
    "ac-12": "Proposed: terminate sessions after confirmed exfiltration detection.",
    "ia-5": "Proposed: verify issuer and audience and rotate connector credentials.",
    "au-2": "Proposed: capture invocation and approval events.",
    "au-3": "Proposed: record caller, session, package and schema digests.",
    "au-6": "Proposed: investigate correlated security findings.",
    "au-9.3": "Proposed: protect canonical audit records with verified immutable retention.",
    "au-10": "Proposed: bind approvals to authenticated identities and invocation arguments.",
    "au-12": "Proposed: measure record completeness and ingestion latency.",
    "cm-7": "Proposed: enforce a trusted MCP server allowlist at the gateway.",
    "sa-10": "Proposed: verify signed package provenance and schema pins.",
    "sc-7": "Proposed: isolate servers and enforce outbound network policy.",
    "si-4": "Proposed: monitor drift, bypass and ordered exfiltration chains.",
}
COMPONENT_ID = "5f9a8c4e-2b71-4d8a-9c3e-1f6b0d8a4e21"


def merge_controls(source: Path, output: Path, control_source: str) -> None:
    document = strict_json(source.read_text(encoding="utf-8"))
    if (not isinstance(document, dict)
            or "component-definition" not in document
            or set(document) - {"component-definition", "$schema"}):
        raise ValueError("Expected an OSCAL component-definition; SSPs require a separate model-specific integration")
    definition = document["component-definition"]
    if not isinstance(definition, dict) or not isinstance(definition.get("metadata"), dict):
        raise ValueError("Component definition metadata is required")
    components = definition.setdefault("components", [])
    if not isinstance(components, list) or any(not isinstance(c, dict) for c in components):
        raise ValueError("Components must be objects")
    components[:] = [c for c in components if c.get("uuid") != COMPONENT_ID]
    components.append({
        "uuid": COMPONENT_ID, "type": "software", "title": "MCP SIEM proposed controls",
        "description": "Implementation intentions only; not certification or evidence of enforcement.",
        "control-implementations": [{
            "uuid": str(uuid.uuid5(uuid.UUID(COMPONENT_ID), "implementation")),
            "source": control_source,
            "description": "Proposed MCP security control mappings; validate against the selected catalog.",
            "implemented-requirements": [
                {"uuid": str(uuid.uuid5(uuid.UUID(COMPONENT_ID), control)),
                 "control-id": control, "description": description}
                for control, description in sorted(CONTROL_DESCRIPTIONS.items())]}],
    })
    definition["metadata"]["last-modified"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    output.write_text(json.dumps(document, indent=2, allow_nan=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--control-source", required=True)
    args = parser.parse_args()
    try:
        merge_controls(args.source, args.output, args.control_source)
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"OSCAL merge failed: {type(exc).__name__}\n")
