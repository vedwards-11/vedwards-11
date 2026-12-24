#!/usr/bin/env python3
"""Extract only explicitly identified MCP components from CycloneDX."""
import argparse
import csv
import json
from pathlib import Path

from mcp_jcs_audit_validator import HASH, load_pinned_manifest, strict_json


def iter_cyclonedx_components(sbom: dict) -> list[dict]:
    components = []
    pending = []

    metadata = sbom.get("metadata")
    if "metadata" in sbom:
        if not isinstance(metadata, dict):
            raise ValueError("CycloneDX metadata must be an object")
        if "component" in metadata:
            pending.append(metadata["component"])
    root_components = sbom.get("components", [])
    if not isinstance(root_components, list):
        raise ValueError("CycloneDX components must be an array")
    pending.extend(reversed(root_components))

    while pending:
        component = pending.pop()
        if not isinstance(component, dict):
            raise ValueError("CycloneDX component entries must be objects")
        components.append(component)
        nested = component.get("components", [])
        if not isinstance(nested, list):
            raise ValueError("CycloneDX nested components must be an array")
        pending.extend(reversed(nested))
    return components


def build_pinned_schemas(sbom_path: Path, out_csv: Path, out_json: Path) -> list[dict]:
    sbom = strict_json(sbom_path.read_text(encoding="utf-8"))
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX SBOM")
    rows = []
    seen = set()
    for component in iter_cyclonedx_components(sbom):
        props = {}
        component_properties = component.get("properties", [])
        if not isinstance(component_properties, list):
            raise ValueError("CycloneDX component properties must be an array")
        for prop in component_properties:
            if not isinstance(prop, dict):
                raise ValueError("CycloneDX component properties must be objects")
            name = prop.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError("CycloneDX component property requires a nonempty name")
            if "value" not in prop:
                raise ValueError("CycloneDX component property requires a value")
            if name not in ("mcp.server_id", "mcp.schema_hash_sha256"):
                continue
            if name in props:
                raise ValueError("Duplicate component property")
            props[name] = prop["value"]
        server = props.get("mcp.server_id")
        if server is None:
            continue
        if not isinstance(server, str) or not server.strip() or server in seen:
            raise ValueError("MCP server IDs must be unique and nonempty")
        seen.add(server)
        hashes = [h["content"] for h in component.get("hashes", [])
                  if h.get("alg", "").upper() == "SHA-256"]
        schema = props.get("mcp.schema_hash_sha256")
        if len(hashes) != 1 or not isinstance(hashes[0], str) or not HASH.fullmatch(hashes[0]):
            raise ValueError("MCP component requires exactly one SHA-256 package digest")
        if not isinstance(schema, str) or not HASH.fullmatch(schema):
            raise ValueError("MCP component requires a SHA-256 schema digest")
        rows.append({"server_id": server, "version": component.get("version", ""),
                     "package_digest_sha256": hashes[0], "schema_hash_sha256": schema,
                     "sbom_ref": sbom_path.name, "mode": "alert_only"})
    if not rows:
        raise ValueError("No explicitly identified MCP components")
    rows.sort(key=lambda row: row["server_id"])
    out_json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    load_pinned_manifest(out_json)
    with out_csv.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("."))
    args = parser.parse_args()
    try:
        rows = build_pinned_schemas(args.sbom, args.out_dir / "mcp_pinned_schemas.csv",
                                    args.out_dir / "mcp_pinned_schemas.json")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(2, f"Manifest generation failed: {type(exc).__name__}\n")
    print(f"Exported {len(rows)} pinned MCP entries")
