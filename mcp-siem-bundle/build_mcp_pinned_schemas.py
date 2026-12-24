#!/usr/bin/env python3
"""Extract only explicitly identified MCP components from CycloneDX."""
import argparse
import csv
import json
from pathlib import Path

from mcp_jcs_audit_validator import HASH, load_pinned_manifest, strict_json


def build_pinned_schemas(sbom_path: Path, out_csv: Path, out_json: Path) -> list[dict]:
    sbom = strict_json(sbom_path.read_text(encoding="utf-8"))
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX SBOM")
    rows = []
    seen = set()
    for component in sbom.get("components", []):
        props = {}
        for prop in component.get("properties", []):
            name = prop["name"]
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
