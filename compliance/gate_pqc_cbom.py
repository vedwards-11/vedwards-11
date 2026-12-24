#!/usr/bin/env python3
"""Fail closed on incomplete or unapproved declared CycloneDX 1.6 crypto inventory.

This validates an inventory policy, not runtime discovery or PQC conformance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ALGORITHMS = {
    "ML-KEM-768": ("kem", "768", "2.16.840.1.101.3.4.4.2", 3),
    "ML-KEM-1024": ("kem", "1024", "2.16.840.1.101.3.4.4.3", 5),
    "ML-DSA-65": ("signature", "65", "2.16.840.1.101.3.4.3.18", 3),
    "ML-DSA-87": ("signature", "87", "2.16.840.1.101.3.4.3.19", 5),
    "X25519MLKEM768": ("combiner", "X25519MLKEM768", None, 3),
}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REQUIRED_DEFAULT = ("ML-KEM-768", "ML-DSA-65", "X25519MLKEM768")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _all_components(components: Any):
    if not isinstance(components, list):
        raise ValueError("components must be an array")
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("component entries must be objects")
        yield component
        yield from _all_components(component.get("components", []))


def _properties(items: Any) -> dict[str, str]:
    if not isinstance(items, list):
        raise ValueError("properties must be an array")
    result = {}
    for prop in items:
        if not isinstance(prop, dict) or not isinstance(prop.get("name"), str) or not isinstance(prop.get("value"), str):
            raise ValueError("property name/value must be strings")
        if prop["name"] in result:
            raise ValueError(f"duplicate property {prop['name']!r}")
        result[prop["name"]] = prop["value"]
    return result


def validate_cbom(path: Path, *, production: bool = False,
                  required: tuple[str, ...] = REQUIRED_DEFAULT,
                  evidence_root: Path | None = None) -> dict[str, Any]:
    failures: list[str] = []
    try:
        raw_cbom = path.read_bytes()
        data = json.loads(raw_cbom.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return {"passed": False, "production_evidence": False,
                "asset_count": 0, "algorithms": [],
                "findings": [f"Cannot read CBOM safely: {type(exc).__name__}"]}

    if data.get("bomFormat") != "CycloneDX" or data.get("specVersion") != "1.6":
        failures.append("Expected CycloneDX 1.6")
    metadata = data.get("metadata")
    meta_component = metadata.get("component") if isinstance(metadata, dict) else None
    if (not isinstance(meta_component, dict)
            or not isinstance(meta_component.get("type"), str)
            or not isinstance(meta_component.get("name"), str)
            or not meta_component["name"].strip()):
        failures.append("metadata.component is required")
    try:
        root_props = _properties(metadata.get("properties", [])) if isinstance(metadata, dict) else {}
    except (ValueError, RecursionError) as exc:
        failures.append(f"metadata: {exc}")
        root_props = {}
    if production and root_props.get("pqc:evidence-class") != "production-observed":
        failures.append("Production mode requires metadata pqc:evidence-class=production-observed")
    try:
        component_roots = []
        if isinstance(meta_component, dict):
            component_roots.append(meta_component)
        top_components = data.get("components", [])
        if not isinstance(top_components, list):
            raise ValueError("components must be an array")
        component_roots.extend(top_components)
        components = list(_all_components(component_roots))
    except ValueError as exc:
        components = []
        failures.append(str(exc))

    assets = [comp for comp in components if comp.get("type") == "cryptographic-asset"]
    if not assets:
        failures.append("No cryptographic-asset components")
    seen_refs: set[str] = set()
    observed: set[str] = set()
    has_production_evidence = bool(assets)

    for component in assets:
        name = component.get("name")
        bom_ref = component.get("bom-ref")
        if not isinstance(name, str) or not name.strip():
            failures.append("Unnamed cryptographic asset")
            name = "<unnamed>"
        if not isinstance(bom_ref, str) or not bom_ref.strip() or bom_ref in seen_refs:
            failures.append(f"{name}: bom-ref must be present and unique")
        else:
            seen_refs.add(bom_ref)
        try:
            props = _properties(component.get("properties", []))
        except ValueError as exc:
            failures.append(f"{name}: {exc}")
            props = {}
        algorithm = props.get("pqc:algorithm", "")
        observed.add(algorithm)
        policy = ALGORITHMS.get(algorithm)
        if policy is None:
            failures.append(f"{name}: unapproved or unknown algorithm {algorithm!r}")
            continue
        status = props.get("pqc:status")
        evidence_class = props.get("pqc:evidence-class")
        source = props.get("pqc:source")
        if status not in {"planned", "approved", "deployed", "retired"}:
            failures.append(f"{name}: missing or invalid pqc:status")
        if evidence_class != "production-observed":
            has_production_evidence = False
        if not isinstance(source, str) or not source.strip():
            failures.append(f"{name}: pqc:source is required")
        if production and (evidence_class != "production-observed"
                           or not SHA256.fullmatch(props.get("pqc:evidence-sha256", ""))):
            failures.append(f"{name}: production mode requires observed evidence and its SHA-256")
        if production and evidence_class == "production-observed":
            evidence_file = props.get("pqc:evidence-file")
            evidence_digest = None
            if not isinstance(evidence_file, str) or not evidence_file.strip():
                failures.append(f"{name}: production mode requires pqc:evidence-file")
            else:
                root = (evidence_root or path.parent).resolve()
                evidence_path = (root / evidence_file).resolve()
                if not evidence_path.is_relative_to(root) or not evidence_path.is_file():
                    failures.append(f"{name}: evidence file must exist beneath the evidence root")
                else:
                    try:
                        evidence_digest = _file_sha256(evidence_path)
                    except OSError:
                        failures.append(f"{name}: production evidence file is unreadable")
                        evidence_digest = None
                if evidence_digest is not None and evidence_digest != props.get("pqc:evidence-sha256"):
                    failures.append(f"{name}: evidence file digest does not match CBOM")

        crypto = component.get("cryptoProperties")
        alg_props = crypto.get("algorithmProperties") if isinstance(crypto, dict) else None
        if not isinstance(crypto, dict) or crypto.get("assetType") != "algorithm" or not isinstance(alg_props, dict):
            failures.append(f"{name}: algorithm cryptoProperties are required")
            continue
        primitive, parameter_set, oid, expected_qlevel = policy
        if alg_props.get("primitive") != primitive:
            failures.append(f"{name}: primitive does not match approved algorithm policy")
        if alg_props.get("parameterSetIdentifier") != parameter_set:
            failures.append(f"{name}: parameterSetIdentifier does not match approved algorithm policy")
        qlevel = alg_props.get("nistQuantumSecurityLevel")
        if type(qlevel) is not int:
            failures.append(f"{name}: nistQuantumSecurityLevel must be an integer")
        elif qlevel != expected_qlevel:
            failures.append(
                f"{name}: nistQuantumSecurityLevel must be {expected_qlevel} "
                "for the approved algorithm"
            )
        classical = alg_props.get("classicalSecurityLevel")
        if type(classical) is not int or classical < 1:
            failures.append(f"{name}: classicalSecurityLevel must be a positive integer")
        if oid is not None and crypto.get("oid") != oid:
            failures.append(f"{name}: OID does not match approved parameter set")
        if oid is None and "oid" in crypto:
            failures.append(f"{name}: no OID is defined by this inventory policy")

    missing = sorted(set(required) - observed)
    if missing:
        failures.append("Required cryptographic assets missing: " + ", ".join(missing))
    return {
        "passed": not failures,
        "production_evidence": production and has_production_evidence and not failures,
        "asset_count": len(assets),
        "algorithms": sorted(observed),
        "findings": failures,
        "cbom_sha256": hashlib.sha256(raw_cbom).hexdigest(),
        "scope": "declared_inventory_only; not runtime discovery or algorithm conformance",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cbom", type=Path)
    parser.add_argument("--production", action="store_true")
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--require", action="append", dest="required")
    args = parser.parse_args()
    result = validate_cbom(args.cbom, production=args.production,
                           required=tuple(args.required) if args.required is not None else REQUIRED_DEFAULT,
                           evidence_root=args.evidence_root)
    if args.report:
        args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if result["passed"]:
        print(f"CBOM inventory policy PASS: {result['asset_count']} declared assets; "
              f"production_evidence={result['production_evidence']}")
        if not result["production_evidence"]:
            print("NOTE: this is a design inventory policy result, not runtime evidence.")
        return 0
    print("CBOM inventory policy FAIL:", file=sys.stderr)
    for failure in result["findings"]:
        print(f"  - {failure}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
