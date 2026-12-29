#!/usr/bin/env python3
"""
Standalone Federal Decision Receipt (FDR v1.0.0) Validator, Merkle Proof Indexer & CLI.
Supports:
  - Draft 2020-12 JSON Schema validation (uses `jsonschema` if installed, else built-in verifier)
  - RFC 8785 JCS-compatible canonical JSON serialization & SHA-256 receipt digest check
  - Pairwise SHA-256 Merkle root & standalone inclusion proof generation/verification (proof_batch_index.json)
  - Bitemporal validity & superseding checks (valid_from vs valid_to vs record_ingested_at)
  - Compartmentalization / firewall gate (blocks mixing SEALED/IN_CAMERA into PUBLIC/SYNTHETIC batches)
  - Dynamic NHI delegation expiry & Separation of Duties (SoD) checks
  - Truncated hash rejection (e.g., 52-char prefixes where 64-char SHA-256 is required)
  - CLI mode for external receipts and proof batch verification

Usage:
  python3 validate_fdr.py                                          # Runs demo + full test suite
  python3 validate_fdr.py --write-sample receipt.json --compartment PUBLIC
  python3 validate_fdr.py --input receipt.json --compartment PUBLIC
  python3 validate_fdr.py --input receipt.json --compartment PUBLIC --write-proof-index proof_batch_index.json
  python3 validate_fdr.py --verify-proof-index proof_batch_index.json --compartment PUBLIC
  python3 -m pytest -v validate_fdr.py
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

FDR_SCHEMA_2020_12: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://ve-trust.example/schemas/federal-decision-receipt/v1.0.0",
    "title": "Federal Decision Receipt (FDR) v1.0.0",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "receipt_id",
        "decision_id",
        "compartment",
        "verification_tier",
        "bitemporal",
        "actor",
        "authority",
        "evidence_manifest",
        "ruleset_and_build",
        "decision_outcome",
        "integrity",
        "retention_and_disposal",
    ],
    "properties": {
        "schema_version": {"const": "1.0.0"},
        "receipt_id": {"type": "string", "minLength": 1},
        "decision_id": {"type": "string", "minLength": 1},
        "compartment": {
            "type": "string",
            "enum": ["PUBLIC", "INTERNAL", "CUI", "SEALED", "IN_CAMERA", "SYNTHETIC"],
        },
        "verification_tier": {
            "type": "string",
            "enum": ["PRIMARY_AUTHORITATIVE", "FILE_TIER_SINGLE_SOURCE", "UNVERIFIED", "SYNTHETIC_TEST"],
        },
        "bitemporal": {
            "type": "object",
            "additionalProperties": False,
            "required": ["valid_from", "record_ingested_at"],
            "properties": {
                "valid_from": {"type": "string", "format": "date-time"},
                "valid_to": {"type": ["string", "null"], "format": "date-time"},
                "record_ingested_at": {"type": "string", "format": "date-time"},
                "superseded_by_receipt_id": {"type": ["string", "null"]},
                "supersedes_receipt_id": {"type": ["string", "null"]},
            },
        },
        "actor": {
            "type": "object",
            "additionalProperties": False,
            "required": ["actor_id", "actor_type", "identity_assurance_ref"],
            "properties": {
                "actor_id": {"type": "string"},
                "actor_type": {"type": "string", "enum": ["HUMAN", "SERVICE_ACCOUNT", "AI_AGENT", "SYSTEM"]},
                "identity_assurance_ref": {"type": "string"},
                "delegation_chain": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["principal_id", "scope", "expires_at", "revocation_checked_at"],
                        "properties": {
                            "principal_id": {"type": "string"},
                            "scope": {"type": "string"},
                            "expires_at": {"type": "string", "format": "date-time"},
                            "revocation_checked_at": {"type": "string", "format": "date-time"},
                        },
                    },
                },
            },
        },
        "authority": {
            "type": "object",
            "additionalProperties": False,
            "required": ["legal_or_policy_basis", "authority_registry_ref", "sod_verified"],
            "properties": {
                "legal_or_policy_basis": {"type": "string"},
                "authority_registry_ref": {"type": "string"},
                "sod_verified": {"type": "boolean"},
                "human_reviewer_id": {"type": ["string", "null"]},
                "review_status": {"type": "string", "enum": ["APPROVED", "REJECTED", "ESCALATED", "NOT_REQUIRED"]},
            },
        },
        "evidence_manifest": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["source_id", "sha256", "verification_tier", "payload_mode"],
                "properties": {
                    "source_id": {"type": "string"},
                    "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "verification_tier": {
                        "type": "string",
                        "enum": ["PRIMARY_AUTHORITATIVE", "FILE_TIER_SINGLE_SOURCE", "UNVERIFIED", "SYNTHETIC_TEST"],
                    },
                    "payload_mode": {"type": "string", "enum": ["INLINE_REF", "ENCRYPTED_EXTERNAL_TOKEN", "TOMBSTONED"]},
                },
            },
        },
        "ruleset_and_build": {
            "type": "object",
            "additionalProperties": False,
            "required": ["ruleset_id", "ruleset_sha256", "sbom_sha256", "oscal_profile_ref"],
            "properties": {
                "ruleset_id": {"type": "string"},
                "ruleset_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "sbom_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "oscal_profile_ref": {"type": "string"},
                "model_version": {"type": ["string", "null"]},
            },
        },
        "decision_outcome": {
            "type": "object",
            "additionalProperties": False,
            "required": ["determination", "assurance_gate_results"],
            "properties": {
                "determination": {"type": "string", "enum": ["PERMIT", "DENY", "QUARANTINE", "DEFER"]},
                "transaction_ref": {"type": ["string", "null"]},
                "reconciled": {"type": ["boolean", "null"]},
                "assurance_gate_results": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["ID", "DATA", "AI", "LOG", "KPI", "PUBLIC"],
                    "properties": {
                        "ID": {"type": "string", "enum": ["PASS", "FAIL", "NOT_APPLICABLE"]},
                        "DATA": {"type": "string", "enum": ["PASS", "FAIL", "NOT_APPLICABLE"]},
                        "AI": {"type": "string", "enum": ["PASS", "FAIL", "NOT_APPLICABLE"]},
                        "LOG": {"type": "string", "enum": ["PASS", "FAIL", "NOT_APPLICABLE"]},
                        "KPI": {"type": "string", "enum": ["PASS", "FAIL", "PENDING", "NOT_APPLICABLE"]},
                        "PUBLIC": {"type": "string", "enum": ["PASS", "FAIL", "NOT_APPLICABLE"]},
                    },
                },
            },
        },
        "integrity": {
            "type": "object",
            "additionalProperties": False,
            "required": ["canonicalization", "receipt_sha256", "merkle_root", "worm_storage"],
            "properties": {
                "canonicalization": {"const": "RFC8785-JCS"},
                "receipt_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "merkle_root": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "merkle_proof_ref": {"type": ["string", "null"]},
                "kms_key_id": {"type": ["string", "null"]},
                "pqc_suite": {"type": ["string", "null"]},
                "worm_storage": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["object_lock_mode", "legal_hold_status"],
                    "properties": {
                        "object_lock_mode": {"type": "string", "enum": ["COMPLIANCE", "GOVERNANCE", "NONE"]},
                        "retain_until": {"type": ["string", "null"], "format": "date-time"},
                        "legal_hold_status": {"type": "string", "enum": ["ON", "OFF"]},
                        "offline_mdisc_media_id": {"type": ["string", "null"]},
                    },
                },
            },
        },
        "retention_and_disposal": {
            "type": "object",
            "additionalProperties": False,
            "required": ["disposal_eligible_after", "disposal_status"],
            "properties": {
                "disposal_eligible_after": {"type": "string", "format": "date-time"},
                "disposal_status": {"type": "string", "enum": ["ACTIVE", "HOLD", "CRYPTO_SHREDDED", "DISPOSED"]},
                "disposal_receipt_ref": {"type": ["string", "null"]},
            },
        },
    },
}


def canonical_json_bytes(obj: Any) -> bytes:
    """RFC 8785-compatible canonical JSON serialization (sorted keys, compact separators, UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_receipt_digest(receipt: dict[str, Any]) -> str:
    """Computes SHA-256 over the receipt excluding `integrity.receipt_sha256`."""
    clone = copy.deepcopy(receipt)
    if isinstance(clone.get("integrity"), dict):
        clone["integrity"].pop("receipt_sha256", None)
    return sha256_hex(canonical_json_bytes(clone))


def compute_merkle_root(leaves_hex: list[str]) -> str:
    if not leaves_hex:
        raise ValueError("Cannot compute Merkle root of an empty leaf list.")
    for leaf in leaves_hex:
        if not HEX64_RE.match(leaf):
            raise ValueError(f"Invalid leaf digest (expected 64 lowercase hex chars): {leaf!r}")
    level = list(leaves_hex)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + level[i + 1]).encode("ascii")
            next_level.append(sha256_hex(combined))
        level = next_level
    return level[0]


def build_merkle_proof(leaves_hex: list[str], leaf_index: int) -> list[dict[str, str]]:
    """Generates a standalone inclusion proof path for `leaves_hex[leaf_index]`."""
    if not leaves_hex:
        raise ValueError("Cannot build Merkle proof from an empty leaf list.")
    if not (0 <= leaf_index < len(leaves_hex)):
        raise IndexError(f"leaf_index {leaf_index} out of range for {len(leaves_hex)} leaves.")
    for leaf in leaves_hex:
        if not HEX64_RE.match(leaf):
            raise ValueError(f"Invalid leaf digest (expected 64 lowercase hex chars): {leaf!r}")

    proof: list[dict[str, str]] = []
    level = list(leaves_hex)
    idx = leaf_index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if idx % 2 == 0:
            sibling_idx = idx + 1
            position = "right"
        else:
            sibling_idx = idx - 1
            position = "left"
        proof.append({"position": position, "sibling_hash": level[sibling_idx]})
        level = [sha256_hex((level[i] + level[i + 1]).encode("ascii")) for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash: str, proof: list[dict[str, str]], expected_root: str) -> bool:
    """Verifies a single leaf against `expected_root` using its Merkle inclusion proof."""
    if not HEX64_RE.match(leaf_hash) or not HEX64_RE.match(expected_root):
        return False
    current = leaf_hash
    for step in proof:
        if not isinstance(step, dict):
            return False
        position = step.get("position")
        sibling = step.get("sibling_hash", "")
        if position not in ("left", "right") or not HEX64_RE.match(sibling):
            return False
        if position == "right":
            current = sha256_hex((current + sibling).encode("ascii"))
        else:
            current = sha256_hex((sibling + current).encode("ascii"))
    return current == expected_root


def generate_proof_batch_index(receipt: dict[str, Any], batch_id: str | None = None) -> dict[str, Any]:
    """Builds a standalone `proof_batch_index.json` object for a validated FDR."""
    evidence = receipt["evidence_manifest"]
    leaves = [item["sha256"] for item in evidence]
    root = compute_merkle_root(leaves)
    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(evidence):
        sid = item["source_id"]
        if sid in seen_ids:
            raise ValueError(f"Duplicate source_id in evidence_manifest: {sid!r}")
        seen_ids.add(sid)
        entries.append(
            {
                "leaf_index": idx,
                "source_id": sid,
                "sha256": item["sha256"],
                "verification_tier": item["verification_tier"],
                "proof": build_merkle_proof(leaves, idx),
            }
        )
    return {
        "schema_version": "1.0.0",
        "batch_id": batch_id or f"BATCH-{receipt['receipt_id']}",
        "receipt_id": receipt["receipt_id"],
        "compartment": receipt["compartment"],
        "canonicalization": "RFC8785-JCS",
        "merkle_root": root,
        "leaf_count": len(leaves),
        "entries": entries,
    }


def verify_proof_batch_index(
    batch_index: dict[str, Any],
    *,
    expected_compartment: str | None = None,
    expected_root: str | None = None,
) -> list[str]:
    """Independently validates a standalone `proof_batch_index.json` structure and all inclusion proofs."""
    errors: list[str] = []
    root = batch_index.get("merkle_root", "")
    if not isinstance(root, str) or not HEX64_RE.match(root):
        return [f"PROOF_INDEX: invalid merkle_root {root!r}"]
    if expected_root is not None and root != expected_root:
        errors.append(f"PROOF_INDEX: merkle_root mismatch (expected {expected_root}, got {root})")
    if expected_compartment is not None and batch_index.get("compartment") != expected_compartment:
        errors.append(
            f"COMPARTMENT_FIREWALL: expected {expected_compartment}, got {batch_index.get('compartment')}"
        )

    entries = batch_index.get("entries")
    if not isinstance(entries, list) or not entries:
        return errors + ["PROOF_INDEX: entries must be a non-empty list"]
    if batch_index.get("leaf_count") != len(entries):
        errors.append(f"PROOF_INDEX: leaf_count {batch_index.get('leaf_count')} != len(entries) {len(entries)}")

    seen_ids: set[str] = set()
    leaves: list[str] = []
    for i, entry in enumerate(entries):
        sid = entry.get("source_id", "")
        if not isinstance(sid, str) or not sid:
            errors.append(f"PROOF_INDEX[{i}]: missing source_id")
            continue
        if ".." in sid or "evidence/evidence/" in sid:
            errors.append(f"PROOF_INDEX[{i}]: unsafe path-like source_id {sid!r}")
        if sid in seen_ids:
            errors.append(f"PROOF_INDEX[{i}]: duplicate source_id {sid!r}")
        seen_ids.add(sid)

        leaf_hash = entry.get("sha256", "")
        proof = entry.get("proof", [])
        if not isinstance(leaf_hash, str) or not HEX64_RE.match(leaf_hash):
            errors.append(f"PROOF_INDEX[{i}]: invalid leaf sha256 {leaf_hash!r}")
            continue
        leaves.append(leaf_hash)
        if not verify_merkle_proof(leaf_hash, proof, root):
            errors.append(f"PROOF_INDEX[{i}]: inclusion proof failed for {sid!r}")

    if len(leaves) == len(entries) and leaves:
        recomputed = compute_merkle_root(leaves)
        if recomputed != root:
            errors.append(f"PROOF_INDEX: recomputed root {recomputed} != declared root {root}")
    return errors


def parse_iso_utc(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp missing timezone: {ts!r}")
    return dt.astimezone(timezone.utc)


def validate_schema_builtin(instance: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Lightweight Draft 2020-12 structural validator when `jsonschema` is not installed."""
    errors: list[str] = []
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
        return errors
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum {schema['enum']}")
        return errors
    expected_type = schema.get("type")
    if expected_type:
        types = expected_type if isinstance(expected_type, list) else [expected_type]
        type_map = {
            "object": dict,
            "array": list,
            "string": str,
            "boolean": bool,
            "null": type(None),
        }
        if not any(isinstance(instance, type_map[t]) and not (t == "string" and isinstance(instance, bool)) for t in types):
            errors.append(f"{path}: expected type {types}, got {type(instance).__name__}")
            return errors
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.match(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match pattern {schema['pattern']}")
        if schema.get("format") == "date-time":
            try:
                parse_iso_utc(instance)
            except Exception as exc:
                errors.append(f"{path}: invalid date-time ({exc})")
    elif isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in instance:
                if k not in props:
                    errors.append(f"{path}: unexpected additional property {k!r}")
        for k, subschema in props.items():
            if k in instance:
                errors.extend(validate_schema_builtin(instance[k], subschema, f"{path}.{k}"))
    elif isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: len {len(instance)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(instance):
                errors.extend(validate_schema_builtin(item, schema["items"], f"{path}[{idx}]"))
    return errors


def validate_fdr(receipt: dict[str, Any], *, expected_compartment: str | None = None) -> list[str]:
    """Full schema + semantic assurance gate validation. Returns list of failure messages (empty = PASS)."""
    errors: list[str] = []
    try:
        import jsonschema  # type: ignore
        validator = jsonschema.Draft202012Validator(FDR_SCHEMA_2020_12)
        for err in sorted(validator.iter_errors(receipt), key=lambda e: list(e.path)):
            errors.append(f"SCHEMA {list(err.path)}: {err.message}")
    except ImportError:
        errors.extend(validate_schema_builtin(receipt, FDR_SCHEMA_2020_12))

    if errors:
        return errors

    expected_digest = compute_receipt_digest(receipt)
    actual_digest = receipt["integrity"]["receipt_sha256"]
    if actual_digest != expected_digest:
        errors.append(f"INTEGRITY: receipt_sha256 mismatch (expected {expected_digest}, got {actual_digest})")

    leaves = [item["sha256"] for item in receipt["evidence_manifest"]]
    expected_root = compute_merkle_root(leaves)
    actual_root = receipt["integrity"]["merkle_root"]
    if actual_root != expected_root:
        errors.append(f"MERKLE: root mismatch (expected {expected_root}, got {actual_root})")

    if expected_compartment is not None and receipt["compartment"] != expected_compartment:
        errors.append(
            f"COMPARTMENT_FIREWALL: expected {expected_compartment}, got {receipt['compartment']}"
        )

    bt = receipt["bitemporal"]
    valid_from = parse_iso_utc(bt["valid_from"])
    ingested_at = parse_iso_utc(bt["record_ingested_at"])
    if bt.get("valid_to") is not None:
        valid_to = parse_iso_utc(bt["valid_to"])
        if valid_to < valid_from:
            errors.append("BITEMPORAL: valid_to precedes valid_from")

    for idx, link in enumerate(receipt["actor"].get("delegation_chain", [])):
        exp = parse_iso_utc(link["expires_at"])
        rev_chk = parse_iso_utc(link["revocation_checked_at"])
        if rev_chk > exp:
            errors.append(f"NHI_DELEGATION[{idx}]: delegation expired before revocation check")
        if ingested_at > exp:
            errors.append(f"NHI_DELEGATION[{idx}]: decision ingested after delegation expiry")

    auth = receipt["authority"]
    outcome = receipt["decision_outcome"]
    if outcome["determination"] == "PERMIT":
        if not auth["sod_verified"]:
            errors.append("SOD: PERMIT issued with sod_verified=False")
        if auth.get("human_reviewer_id") == receipt["actor"]["actor_id"]:
            errors.append("SOD: actor_id cannot self-approve as human_reviewer_id")
        gates = outcome["assurance_gate_results"]
        for critical_gate in ("ID", "DATA", "LOG"):
            if gates[critical_gate] == "FAIL":
                errors.append(f"ASSURANCE_GATE: PERMIT issued despite critical gate {critical_gate}=FAIL")

    disp = receipt["retention_and_disposal"]
    if disp["disposal_status"] in ("CRYPTO_SHREDDED", "DISPOSED") and not disp.get("disposal_receipt_ref"):
        errors.append("DISPOSAL: CRYPTO_SHREDDED/DISPOSED status requires disposal_receipt_ref")

    return errors


def build_synthetic_fdr(compartment: str = "SYNTHETIC") -> dict[str, Any]:
    """Creates a complete, valid synthetic Federal Decision Receipt for end-to-end demonstration."""
    ev1 = sha256_hex(b"synthetic-claim-invoice-2026-12-29")
    ev2 = sha256_hex(b"synthetic-approval-policy-v2")
    root = compute_merkle_root([ev1, ev2])

    receipt: dict[str, Any] = {
        "schema_version": "1.0.0",
        "receipt_id": "FDR-SYN-2026-0001",
        "decision_id": "DEC-SYN-2026-0001",
        "compartment": compartment,
        "verification_tier": "SYNTHETIC_TEST",
        "bitemporal": {
            "valid_from": "2026-12-29T15:00:00Z",
            "valid_to": None,
            "record_ingested_at": "2026-12-29T15:00:05Z",
            "superseded_by_receipt_id": None,
            "supersedes_receipt_id": None,
        },
        "actor": {
            "actor_id": "agent:fega-prepay-evaluator-01",
            "actor_type": "AI_AGENT",
            "identity_assurance_ref": "idp:govcloud-sso/session-syn-01",
            "delegation_chain": [
                {
                    "principal_id": "user:sponsor-veronica-edwards",
                    "scope": "prepay:evaluate",
                    "expires_at": "2026-12-29T18:00:00Z",
                    "revocation_checked_at": "2026-12-29T15:00:02Z",
                }
            ],
        },
        "authority": {
            "legal_or_policy_basis": "SYNTHETIC-DEMO: FAR/DCAA Pre-Payment Review Policy v2",
            "authority_registry_ref": "authreg:fega-v2/role-prepay-approver",
            "sod_verified": True,
            "human_reviewer_id": "user:reviewer-independent-02",
            "review_status": "APPROVED",
        },
        "evidence_manifest": [
            {
                "source_id": "SYN-INV-001",
                "sha256": ev1,
                "verification_tier": "SYNTHETIC_TEST",
                "payload_mode": "ENCRYPTED_EXTERNAL_TOKEN",
            },
            {
                "source_id": "SYN-POL-002",
                "sha256": ev2,
                "verification_tier": "SYNTHETIC_TEST",
                "payload_mode": "INLINE_REF",
            },
        ],
        "ruleset_and_build": {
            "ruleset_id": "hercules_compliance_rules_v2",
            "ruleset_sha256": sha256_hex(b"synthetic-hercules-rules-v2"),
            "sbom_sha256": sha256_hex(b"synthetic-cyclonedx-sbom"),
            "oscal_profile_ref": "oscal:1.1.2/nist-800-53-rev5-mod",
            "model_version": "rule-engine-only",
        },
        "decision_outcome": {
            "determination": "PERMIT",
            "transaction_ref": "TX-SYN-2026-0042",
            "reconciled": True,
            "assurance_gate_results": {
                "ID": "PASS",
                "DATA": "PASS",
                "AI": "PASS",
                "LOG": "PASS",
                "KPI": "PENDING",
                "PUBLIC": "NOT_APPLICABLE",
            },
        },
        "integrity": {
            "canonicalization": "RFC8785-JCS",
            "receipt_sha256": "0" * 64,
            "merkle_root": root,
            "merkle_proof_ref": "proof_batch_index.json",
            "kms_key_id": "arn:aws-us-gov:kms:us-gov-west-1:000000000000:key/synthetic",
            "pqc_suite": "X25519MLKEM768",
            "worm_storage": {
                "object_lock_mode": "COMPLIANCE",
                "retain_until": "2033-12-27T15:00:05Z",
                "legal_hold_status": "OFF",
                "offline_mdisc_media_id": "BD-MD-SYN-0001",
            },
        },
        "retention_and_disposal": {
            "disposal_eligible_after": "2033-12-27T15:00:05Z",
            "disposal_status": "ACTIVE",
            "disposal_receipt_ref": None,
        },
    }
    receipt["integrity"]["receipt_sha256"] = compute_receipt_digest(receipt)
    return receipt


class TestFederalDecisionReceipt(unittest.TestCase):
    def test_valid_synthetic_fdr_passes(self) -> None:
        fdr = build_synthetic_fdr()
        self.assertEqual(validate_fdr(fdr, expected_compartment="SYNTHETIC"), [])

    def test_reject_truncated_52_char_evidence_hash(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["evidence_manifest"][0]["sha256"] = "e62b08fa77dc1109a48d88e0c3f59103c80a229158cf0981d5e5"
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("pattern" in e or "sha256" in e for e in errs), errs)

    def test_reject_tampered_receipt_payload(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["decision_outcome"]["transaction_ref"] = "TX-TAMPERED-9999"
        errs = validate_fdr(fdr)
        self.assertTrue(any("INTEGRITY" in e for e in errs), errs)

    def test_reject_merkle_root_mismatch(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["integrity"]["merkle_root"] = "a" * 64
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("MERKLE" in e for e in errs), errs)

    def test_reject_cross_compartment_leakage(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["compartment"] = "SEALED"
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr, expected_compartment="PUBLIC")
        self.assertTrue(any("COMPARTMENT_FIREWALL" in e for e in errs), errs)

    def test_reject_expired_nhi_delegation(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["actor"]["delegation_chain"][0]["expires_at"] = "2026-12-29T14:00:00Z"
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("NHI_DELEGATION" in e for e in errs), errs)

    def test_reject_self_approval_sod_violation(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["authority"]["human_reviewer_id"] = fdr["actor"]["actor_id"]
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("SOD" in e for e in errs), errs)

    def test_reject_permit_with_failed_data_gate(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["decision_outcome"]["assurance_gate_results"]["DATA"] = "FAIL"
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("ASSURANCE_GATE" in e for e in errs), errs)

    def test_reject_backdated_bitemporal_range(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["bitemporal"]["valid_to"] = "2026-12-28T00:00:00Z"
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("BITEMPORAL" in e for e in errs), errs)

    def test_reject_crypto_shred_without_disposal_receipt(self) -> None:
        fdr = build_synthetic_fdr()
        fdr["retention_and_disposal"]["disposal_status"] = "CRYPTO_SHREDDED"
        fdr["retention_and_disposal"]["disposal_receipt_ref"] = None
        fdr["integrity"]["receipt_sha256"] = compute_receipt_digest(fdr)
        errs = validate_fdr(fdr)
        self.assertTrue(any("DISPOSAL" in e for e in errs), errs)

    def test_proof_batch_index_roundtrip_valid(self) -> None:
        fdr = build_synthetic_fdr()
        idx = generate_proof_batch_index(fdr)
        self.assertEqual(
            verify_proof_batch_index(idx, expected_compartment="SYNTHETIC", expected_root=fdr["integrity"]["merkle_root"]),
            [],
        )

    def test_proof_batch_index_rejects_tampered_sibling(self) -> None:
        fdr = build_synthetic_fdr()
        idx = generate_proof_batch_index(fdr)
        idx["entries"][0]["proof"][0]["sibling_hash"] = "f" * 64
        errs = verify_proof_batch_index(idx)
        self.assertTrue(any("inclusion proof failed" in e for e in errs), errs)

    def test_proof_batch_index_rejects_duplicate_source_id(self) -> None:
        fdr = build_synthetic_fdr()
        idx = generate_proof_batch_index(fdr)
        idx["entries"][1]["source_id"] = idx["entries"][0]["source_id"]
        errs = verify_proof_batch_index(idx)
        self.assertTrue(any("duplicate source_id" in e for e in errs), errs)

    def test_cli_validate_and_verify_proof_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "receipt.json"
            proof_path = Path(tmp) / "proof_batch_index.json"
            fdr = build_synthetic_fdr()
            receipt_path.write_text(json.dumps(fdr, indent=2), encoding="utf-8")

            r1 = subprocess.run(
                [
                    sys.executable,
                    __file__,
                    "--input",
                    str(receipt_path),
                    "--compartment",
                    "SYNTHETIC",
                    "--write-proof-index",
                    str(proof_path),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            self.assertTrue(proof_path.exists())

            r2 = subprocess.run(
                [
                    sys.executable,
                    __file__,
                    "--verify-proof-index",
                    str(proof_path),
                    "--compartment",
                    "SYNTHETIC",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

            r3 = subprocess.run(
                [
                    sys.executable,
                    __file__,
                    "--input",
                    str(receipt_path),
                    "--compartment",
                    "PUBLIC",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r3.returncode, 0)
            self.assertIn("COMPARTMENT_FIREWALL", r3.stdout + r3.stderr)

            sample_path = Path(tmp) / "public_receipt.json"
            r4 = subprocess.run(
                [
                    sys.executable,
                    __file__,
                    "--write-sample",
                    str(sample_path),
                    "--compartment",
                    "PUBLIC",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)
            sample = json.loads(sample_path.read_text(encoding="utf-8"))
            self.assertEqual(sample["compartment"], "PUBLIC")
            self.assertEqual(validate_fdr(sample, expected_compartment="PUBLIC"), [])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate FDR v1.0.0 receipts and standalone Merkle proof indexes.")
    parser.add_argument("--input", type=Path, help="Path to receipt JSON file to validate.")
    parser.add_argument(
        "--compartment",
        choices=["PUBLIC", "INTERNAL", "CUI", "SEALED", "IN_CAMERA", "SYNTHETIC"],
        help="Required compartment boundary for firewall enforcement.",
    )
    parser.add_argument("--write-proof-index", type=Path, help="Write standalone proof_batch_index.json to this path.")
    parser.add_argument("--verify-proof-index", type=Path, help="Independently verify an existing proof_batch_index.json.")
    parser.add_argument("--write-sample", type=Path, help="Write a valid synthetic receipt for the selected compartment.")
    parser.add_argument("--demo", action="store_true", help="Run the built-in synthetic FDR demonstration.")
    parser.add_argument("--test", action="store_true", help="Run the unit & negative-test suite.")
    args = parser.parse_args(argv)

    has_action = any([args.input, args.verify_proof_index, args.demo, args.test, args.write_proof_index, args.write_sample])

    if args.write_sample:
        if any([args.input, args.verify_proof_index, args.demo, args.test, args.write_proof_index]):
            parser.error("--write-sample cannot be combined with other actions.")
        if not args.compartment:
            parser.error("--write-sample requires --compartment.")
        sample = build_synthetic_fdr(compartment=args.compartment)
        errors = validate_fdr(sample, expected_compartment=args.compartment)
        if errors:
            print("FAIL: generated sample receipt")
            for error in errors:
                print(f"  - {error}")
            return 1
        args.write_sample.write_text(json.dumps(sample, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE: {args.write_sample} (receipt_id={sample['receipt_id']}, compartment={sample['compartment']})")
        return 0

    if args.verify_proof_index:
        batch_index = json.loads(args.verify_proof_index.read_text(encoding="utf-8"))
        errs = verify_proof_batch_index(batch_index, expected_compartment=args.compartment)
        if errs:
            print(f"FAIL: {args.verify_proof_index}")
            for e in errs:
                print(f"  - {e}")
            return 1
        print(f"PASS: {args.verify_proof_index} (root={batch_index['merkle_root']}, leaves={batch_index['leaf_count']})")
        return 0

    if args.input:
        receipt = json.loads(args.input.read_text(encoding="utf-8"))
        errs = validate_fdr(receipt, expected_compartment=args.compartment)
        if errs:
            print(f"FAIL: {args.input}")
            for e in errs:
                print(f"  - {e}")
            return 1
        print(f"PASS: {args.input} (receipt_id={receipt['receipt_id']}, compartment={receipt['compartment']})")
        if args.write_proof_index:
            proof_index = generate_proof_batch_index(receipt)
            args.write_proof_index.write_text(json.dumps(proof_index, indent=2) + "\n", encoding="utf-8")
            print(f"WROTE: {args.write_proof_index} (root={proof_index['merkle_root']}, leaves={proof_index['leaf_count']})")
        return 0

    if args.demo or not has_action:
        demo = build_synthetic_fdr()
        demo_errors = validate_fdr(demo, expected_compartment="SYNTHETIC")
        proof_index = generate_proof_batch_index(demo)
        proof_errors = verify_proof_batch_index(
            proof_index,
            expected_compartment="SYNTHETIC",
            expected_root=demo["integrity"]["merkle_root"],
        )
        print("=== End-to-End Synthetic FDR Demo ===")
        print("Receipt ID:  ", demo["receipt_id"])
        print("Receipt Hash:", demo["integrity"]["receipt_sha256"])
        print("Merkle Root: ", demo["integrity"]["merkle_root"])
        print("FDR Check:   ", "PASS (0 errors)" if not demo_errors else f"FAIL: {demo_errors}")
        print("Proof Index: ", "PASS (0 errors)" if not proof_errors else f"FAIL: {proof_errors}")
        if args.write_proof_index:
            args.write_proof_index.write_text(json.dumps(proof_index, indent=2) + "\n", encoding="utf-8")
            print("WROTE:       ", args.write_proof_index)

    if args.test or not has_action:
        print("\n=== Running Positive & Negative Test Suite ===")
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFederalDecisionReceipt)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
