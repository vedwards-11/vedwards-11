package fega.runtime.verification

import rego.v1

# Timestamps anchored to policy cutoffs (UTC epoch seconds)
fixture_t_2026_12_31 := 1798761599  # Before 2027-12-31 cutoff
fixture_t_2027_12_31 := 1830297599  # Exact 2027 cutoff (inclusive)
fixture_t_2028_01_01 := 1830297600  # Immediately after 2027 cutoff
fixture_t_2028_12_31 := 1861919999  # Exact 2028 cutoff (inclusive)
fixture_t_2029_01_01 := 1861920000  # Immediately after 2028 cutoff
fixture_t_2032_12_31 := 1988150399  # Exact 2032 cutoff (inclusive)
fixture_t_2033_01_01 := 1988150400  # Immediately after 2032 cutoff

# Helper: base valid ML-DSA-87 input
base_mldsa := {
    "evaluation_epoch_sec": fixture_t_2026_12_31,
    "crypto": {
        "algorithm": "ML-DSA-87",
        "mode": "pure",
        "context_bytes": [1, 2, 3, 4],
        "deterministic": false,
        "airgapped_fault_protected": false,
        "legacy_verify_only": false,
        "dual_signature": false,
    },
    "storage": {
        "signature_location": "s3_detached_sidecar",
    },
}

# ---------------------------------------------------------------------------
# Baseline PASS
# ---------------------------------------------------------------------------
test_pass_pure_mldsa87_hedged_sidecar if {
    res := decision with input as base_mldsa
    res.status == "PASS"
    res.http_code == 200
    count(res.reasons) == 0
}

# ---------------------------------------------------------------------------
# FEGA-PQC-001: Immediate disallowance (effective Dec 30, 2026)
# ---------------------------------------------------------------------------
test_block_pqc_001_disallowed_immediate if {
    bad := {
        "evaluation_epoch_sec": fixture_t_2026_12_31,
        "crypto": {
            "algorithm": "DH_GROUP_24",
            "legacy_verify_only": false,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as bad
    res.status == "BLOCK"
    res.http_code == 403
    some r in res.reasons
    startswith(r, "FEGA-PQC-001")
}

test_pass_pqc_001_legacy_verify_only_allowed if {
    ok := {
        "evaluation_epoch_sec": fixture_t_2026_12_31,
        "crypto": {
            "algorithm": "DSA",
            "legacy_verify_only": true,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as ok
    res.status == "PASS"
    res.http_code == 200
}

# ---------------------------------------------------------------------------
# FEGA-PQC-002: Sub-384-bit curves blocked after 2027-12-31
# ---------------------------------------------------------------------------
test_block_pqc_002_sub384_after_2027 if {
    bad := {
        "evaluation_epoch_sec": fixture_t_2028_01_01,
        "crypto": {
            "algorithm": "P-256",
            "legacy_verify_only": false,
            "dual_signature": false,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as bad
    res.status == "BLOCK"
    res.http_code == 403
    some r in res.reasons
    startswith(r, "FEGA-PQC-002")
}

test_pass_pqc_002_sub384_with_verified_dual_sig if {
    ok := {
        "evaluation_epoch_sec": fixture_t_2028_01_01,
        "crypto": {
            "algorithm": "Ed25519",
            "legacy_verify_only": false,
            "dual_signature": true,
            "pqc_component": "ML-DSA-87",
            "all_components_verified": true,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as ok
    res.status == "PASS"
    res.http_code == 200
}

# ---------------------------------------------------------------------------
# FEGA-PQC-003: Phase 2 classical schemes blocked after 2032-12-31
# ---------------------------------------------------------------------------
test_block_pqc_003_p384_after_2032 if {
    bad := {
        "evaluation_epoch_sec": fixture_t_2033_01_01,
        "crypto": {
            "algorithm": "ECC_NIST_P384_HSM",
            "legacy_verify_only": false,
            "dual_signature": false,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as bad
    res.status == "BLOCK"
    res.http_code == 403
    some r in res.reasons
    startswith(r, "FEGA-PQC-003")
}

# ---------------------------------------------------------------------------
# FEGA-PQC-004: HashML-DSA-87 requires >=256-bit collision-resistant hash
# ---------------------------------------------------------------------------
test_block_pqc_004_hashml_sha256_rejected if {
    bad := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/mode", "value": "HashML-DSA"},
        {"op": "add", "path": "/crypto/prehash_alg", "value": "SHA-256"},
    ])
    res := decision with input as bad
    res.status == "BLOCK"
    res.http_code == 403
    some r in res.reasons
    startswith(r, "FEGA-PQC-004")
}

test_pass_pqc_004_hashml_sha512_allowed if {
    ok := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/mode", "value": "HashML-DSA"},
        {"op": "add", "path": "/crypto/prehash_alg", "value": "SHA-512"},
    ])
    res := decision with input as ok
    res.status == "PASS"
    res.http_code == 200
}

# ---------------------------------------------------------------------------
# FEGA-PQC-005: ML-DSA-87 context string > 255 bytes
# ---------------------------------------------------------------------------
test_block_pqc_005_context_over_255_bytes if {
    ctx_256 := [i | i := numbers.range(0, 255)[_]]
    bad := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/context_bytes", "value": ctx_256},
    ])
    res := decision with input as bad
    res.status == "BLOCK"
    res.http_code == 403
    some r in res.reasons
    startswith(r, "FEGA-PQC-005")
}

test_pass_pqc_005_context_exact_255_bytes if {
    ctx_255 := [i | i := numbers.range(0, 254)[_]]
    ok := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/context_bytes", "value": ctx_255},
    ])
    res := decision with input as ok
    res.status == "PASS"
    res.http_code == 200
}

# ---------------------------------------------------------------------------
# FEGA-PQC-006: ML-DSA-87 signature inside S3 user metadata
# ---------------------------------------------------------------------------
test_block_pqc_006_s3_user_metadata_rejected if {
    bad := json.patch(base_mldsa, [
        {"op": "replace", "path": "/storage/signature_location", "value": "s3_user_metadata"},
    ])
    res := decision with input as bad
    res.status == "BLOCK"
    res.http_code == 403
    some r in res.reasons
    startswith(r, "FEGA-PQC-006")
}

# ---------------------------------------------------------------------------
# FEGA-PQC-W01: Sub-384-bit curves quarantined <= 2027-12-31
# ---------------------------------------------------------------------------
test_quarantine_w01_sub384_before_cutoff if {
    warn := {
        "evaluation_epoch_sec": fixture_t_2027_12_31,
        "crypto": {
            "algorithm": "ECDSA_P256",
            "legacy_verify_only": false,
            "dual_signature": false,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as warn
    res.status == "QUARANTINE"
    res.http_code == 202
    some r in res.reasons
    startswith(r, "FEGA-PQC-W01")
}

# ---------------------------------------------------------------------------
# FEGA-PQC-W02: Phase 2 classical schemes quarantined 2029-01-01..2032-12-31
# ---------------------------------------------------------------------------
test_pass_w02_p384_on_2028_cutoff if {
    ok := {
        "evaluation_epoch_sec": fixture_t_2028_12_31,
        "crypto": {
            "algorithm": "ECC_NIST_P384_HSM",
            "legacy_verify_only": false,
            "dual_signature": false,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as ok
    res.status == "PASS"
    res.http_code == 200
}

test_quarantine_w02_p384_after_2028_before_2033 if {
    warn := {
        "evaluation_epoch_sec": fixture_t_2029_01_01,
        "crypto": {
            "algorithm": "ECC_NIST_P384_HSM",
            "legacy_verify_only": false,
            "dual_signature": false,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }
    res := decision with input as warn
    res.status == "QUARANTINE"
    res.http_code == 202
    some r in res.reasons
    startswith(r, "FEGA-PQC-W02")
}

# ---------------------------------------------------------------------------
# FEGA-PQC-W03: Deterministic ML-DSA-87 without fault protection
# ---------------------------------------------------------------------------
test_quarantine_w03_deterministic_without_fault_protection if {
    warn := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/deterministic", "value": true},
        {"op": "replace", "path": "/crypto/airgapped_fault_protected", "value": false},
    ])
    res := decision with input as warn
    res.status == "QUARANTINE"
    res.http_code == 202
    some r in res.reasons
    startswith(r, "FEGA-PQC-W03")
}

test_pass_w03_deterministic_with_fault_protection if {
    ok := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/deterministic", "value": true},
        {"op": "replace", "path": "/crypto/airgapped_fault_protected", "value": true},
    ])
    res := decision with input as ok
    res.status == "PASS"
    res.http_code == 200
}

test_pqc_001_start_boundary if {
    base := {
        "crypto": {"algorithm": "DSA", "legacy_verify_only": false},
        "evaluation_epoch_sec": 1798588799,
    }
    before := decision with input as base
    before.status == "PASS"
    at_start := decision with input as object.union(base, {"evaluation_epoch_sec": 1798588800})
    at_start.status == "BLOCK"
    some reason in at_start.reasons
    startswith(reason, "FEGA-PQC-001")
}

test_pqc_003_exact_cutoff_quarantines if {
    payload := {
        "evaluation_epoch_sec": fixture_t_2032_12_31,
        "crypto": {"algorithm": "P-384", "legacy_verify_only": false},
    }
    result := decision with input as payload
    result.status == "QUARANTINE"
    result.http_code == 202
    some reason in result.reasons
    startswith(reason, "FEGA-PQC-W02")
}

test_unverified_or_missing_dual_verification_is_blocked if {
    base := {
        "evaluation_epoch_sec": fixture_t_2028_01_01,
        "crypto": {
            "algorithm": "P-256",
            "legacy_verify_only": false,
            "dual_signature": true,
            "pqc_component": "ML-DSA-87",
        },
    }
    missing := decision with input as base
    unverified := decision with input as json.patch(base, [
        {"op": "add", "path": "/crypto/all_components_verified", "value": false},
    ])
    every result in [missing, unverified] {
        result.status == "BLOCK"
        some reason in result.reasons
        startswith(reason, "FEGA-PQC-002")
    }
}

test_legacy_mldsa_spelling_remains_supported if {
    payload := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/algorithm", "value": "ML_DSA_87"},
        {"op": "replace", "path": "/crypto/deterministic", "value": true},
    ])
    result := decision with input as payload
    result.status == "QUARANTINE"
    some reason in result.reasons
    startswith(reason, "FEGA-PQC-W03")
}

test_w03_excludes_other_algorithms if {
    payload := {
        "evaluation_epoch_sec": fixture_t_2026_12_31,
        "crypto": {
            "algorithm": "P-384",
            "legacy_verify_only": false,
            "deterministic": true,
        },
    }
    result := decision with input as payload
    result.status == "PASS"
    count(result.reasons) == 0
}

test_block_retains_all_block_and_quarantine_reasons if {
    payload := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/context_bytes", "value": numbers.range(0, 255)},
        {"op": "replace", "path": "/storage/signature_location", "value": "s3_user_metadata"},
        {"op": "replace", "path": "/crypto/deterministic", "value": true},
    ])
    result := decision with input as payload
    result.status == "BLOCK"
    result.http_code == 403
    count(result.reasons) == 3
    some r5 in result.reasons
    startswith(r5, "FEGA-PQC-005")
    some r6 in result.reasons
    startswith(r6, "FEGA-PQC-006")
    some warning in result.reasons
    startswith(warning, "FEGA-PQC-W03")
}

test_missing_required_fields_block if {
    missing_time := object.remove(base_mldsa, ["evaluation_epoch_sec"])
    missing_legacy := json.patch(base_mldsa, [
        {"op": "remove", "path": "/crypto/legacy_verify_only"},
    ])
    every payload in [missing_time, missing_legacy] {
        result := decision with input as payload
        result.status == "BLOCK"
        result.http_code == 403
        some reason in result.reasons
        startswith(reason, "FEGA-PQC-INPUT")
    }
}

test_hashml_missing_prehash_blocks if {
    payload := json.patch(base_mldsa, [
        {"op": "replace", "path": "/crypto/mode", "value": "HashML-DSA"},
    ])
    result := decision with input as payload
    result.status == "BLOCK"
    some reason in result.reasons
    startswith(reason, "FEGA-PQC-004")
}

test_unrecognized_algorithm_blocks if {
    every alg in ["RSA-1024", "rsa-2048", "ML-KEM-1024", "ML-DSA-65", "X25519", "ML-DSA-8x"] {
        payload := json.patch(base_mldsa, [{"op": "replace", "path": "/crypto/algorithm", "value": alg}])
        result := decision with input as payload
        result.status == "BLOCK"
        result.http_code == 403
        result.reasons == {sprintf("FEGA-PQC-000 [BLOCK]: crypto.algorithm %q is not recognized by this policy", [alg])}
    }
}

test_missing_algorithm_blocks_with_pqc_000 if {
    payload := json.patch(base_mldsa, [{"op": "remove", "path": "/crypto/algorithm"}])
    result := decision with input as payload
    result.status == "BLOCK"
    result.http_code == 403
    result.reasons == {"FEGA-PQC-000 [BLOCK]: crypto.algorithm is missing or is not a string"}
}

test_unrecognized_algorithm_has_no_legacy_or_dual_exemption if {
    base := json.patch(base_mldsa, [{"op": "replace", "path": "/crypto/algorithm", "value": "RSA-1024"}])
    legacy := json.patch(base, [{"op": "replace", "path": "/crypto/legacy_verify_only", "value": true}])
    dual := json.patch(base, [
        {"op": "replace", "path": "/crypto/dual_signature", "value": true},
        {"op": "add", "path": "/crypto/pqc_component", "value": "ML-DSA-87"},
        {"op": "add", "path": "/crypto/all_components_verified", "value": true},
    ])
    every payload in [legacy, dual] {
        result := decision with input as payload
        result.status == "BLOCK"
        some reason in result.reasons
        startswith(reason, "FEGA-PQC-000")
    }
}

test_approved_pqc_signature_algorithms_pass if {
    every alg in approved_pqc_sigs {
        payload := json.patch(base_mldsa, [{"op": "replace", "path": "/crypto/algorithm", "value": alg}])
        result := decision with input as payload
        result.status == "PASS"
    }
}
