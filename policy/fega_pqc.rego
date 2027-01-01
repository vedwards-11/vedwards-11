package fega.runtime.verification

import rego.v1

# Algorithms not named in the sets below are blocked; names match exactly. This
# is not a full input schema. The caller must validate all other fields and provide a trusted
# evaluation time, operation type, and independently verified signature results.
# Returned HTTP codes are advisory; enforcement belongs to the caller.
#
# ---------------------------------------------------------------------------
# Reference cutoffs (Unix epoch seconds, UTC)
#   2026-12-30T00:00:00Z -> Immediate disallowance / deprecation announcement
#   2027-12-31T23:59:59Z -> Sub-384-bit curves disallowed for new use
#   2028-12-31T23:59:59Z -> RSA >=2048, P-384, P-521, Ed448 deprecated
#   2032-12-31T23:59:59Z -> All quantum-vulnerable public-key disallowed
# ---------------------------------------------------------------------------
cutoff_2026_start := 1798588800
cutoff_2027_end := 1830297599
cutoff_2028_end := 1861919999
cutoff_2032_end := 1988150399

now_sec := input.evaluation_epoch_sec

# Immediately disallowed legacy algorithms (effective Dec 30, 2026)
disallowed_immediate := {
    "DSA",
    "DH_GROUP_22",
    "DH_GROUP_23",
    "DH_GROUP_24",
    "EC_PAIRING",
    "DILITHIUM_LEGACY",  # Non-interoperable pre-FIPS-204 Dilithium
}

# Sub-384-bit curves: deprecated now; disallowed for new use after 2027-12-31
sub384_curves := {
    "P-224",
    "P-256",
    "ECDSA_P256",
    "ECDH_P256",
    "Ed25519",
    "K-233",
    "K-283",
    "B-233",
    "B-283",
}

# Classical >=384-bit / RSA schemes: deprecated after 2028-12-31
phase2_classical := {
    "ECC_NIST_P384_HSM",
    "P-384",
    "P-521",
    "Ed448",
    "RSA-2048",
    "RSA-3072",
    "RSA-4096",
    "DH_GROUP_14",
    "DH_GROUP_15",
    "DH_GROUP_16",
    "DH_GROUP_17",
    "DH_GROUP_18",
}

approved_pqc_sigs := {"ML_DSA_87", "ML-DSA-87", "SLH_DSA_SHA2_256f", "SLH_DSA_SHAKE_256f"}
approved_hashml87_hashes := {"SHA-512", "SHAKE256-512"}

recognized_algorithms := ((disallowed_immediate | sub384_curves) | phase2_classical) | approved_pqc_sigs

# ---------------------------------------------------------------------------
# Hard BLOCK rules (HTTP 403)
# ---------------------------------------------------------------------------
deny contains "FEGA-PQC-INPUT [BLOCK]: evaluation_epoch_sec must be a nonnegative integer" if {
    not valid_evaluation_epoch
}

valid_evaluation_epoch if {
    is_number(input.evaluation_epoch_sec)
    input.evaluation_epoch_sec >= 0
    floor(input.evaluation_epoch_sec) == input.evaluation_epoch_sec
}

deny contains "FEGA-PQC-INPUT [BLOCK]: crypto.legacy_verify_only must be a boolean" if {
    not valid_legacy_verify_only
}

valid_legacy_verify_only if {
    is_boolean(input.crypto.legacy_verify_only)
}

deny contains "FEGA-PQC-INPUT [BLOCK]: crypto.algorithm must be a nonempty string" if {
    not valid_algorithm
}

valid_algorithm if {
    is_string(input.crypto.algorithm)
    input.crypto.algorithm != ""
}

# Applies even to legacy verification and dual signatures
deny contains msg if {
    valid_algorithm
    alg := input.crypto.algorithm
    not alg in recognized_algorithms
    msg := sprintf("FEGA-PQC-INPUT [BLOCK]: crypto.algorithm %q is not recognized by this policy", [alg])
}

deny contains msg if {
    alg := input.crypto.algorithm
    alg in disallowed_immediate
    now_sec >= cutoff_2026_start
    not input.crypto.legacy_verify_only
    msg := sprintf("FEGA-PQC-001 [BLOCK]: Algorithm %q is disallowed effective 2026-12-30", [alg])
}

deny contains msg if {
    alg := input.crypto.algorithm
    alg in sub384_curves
    now_sec > cutoff_2027_end
    not input.crypto.legacy_verify_only
    not is_valid_hybrid_or_dual
    msg := sprintf("FEGA-PQC-002 [BLOCK]: %q disallowed for new use after 2027-12-31 without approved hybrid/dual PQC", [alg])
}

deny contains msg if {
    alg := input.crypto.algorithm
    alg in phase2_classical
    now_sec > cutoff_2032_end
    not input.crypto.legacy_verify_only
    not is_valid_hybrid_or_dual
    msg := sprintf("FEGA-PQC-003 [BLOCK]: %q disallowed after 2032-12-31 without approved hybrid/dual PQC", [alg])
}

# Reject HashML-DSA-87 if pre-hash collision resistance < 256 bits
deny contains msg if {
    input.crypto.algorithm in {"ML_DSA_87", "ML-DSA-87"}
    input.crypto.mode == "HashML-DSA"
    prehash := object.get(input.crypto, "prehash_alg", "<missing>")
    not prehash in approved_hashml87_hashes
    msg := sprintf("FEGA-PQC-004 [BLOCK]: HashML-DSA-87 requires >=256-bit collision-resistant hash (got %v)", [prehash])
}

# Reject ML-DSA-87 context strings > 255 bytes
deny contains msg if {
    input.crypto.algorithm in {"ML_DSA_87", "ML-DSA-87"}
    count(input.crypto.context_bytes) > 255
    msg := "FEGA-PQC-005 [BLOCK]: ML-DSA-87 context string exceeds FIPS 204 255-byte maximum"
}

# Reject storing raw/encoded ML-DSA-87 signature inside S3 user metadata (2 KB limit)
deny contains msg if {
    input.crypto.algorithm in {"ML_DSA_87", "ML-DSA-87"}
    input.storage.signature_location == "s3_user_metadata"
    msg := "FEGA-PQC-006 [BLOCK]: ML-DSA-87 signature (4627 B raw) exceeds S3 2 KB user metadata limit; use detached sidecar"
}

# ---------------------------------------------------------------------------
# QUARANTINE / Migration warning rules (HTTP 202)
# ---------------------------------------------------------------------------
quarantine contains msg if {
    alg := input.crypto.algorithm
    alg in sub384_curves
    now_sec <= cutoff_2027_end
    not is_valid_hybrid_or_dual
    msg := sprintf("FEGA-PQC-W01 [QUARANTINE]: %q is deprecated; complete migration before 2027-12-31", [alg])
}

quarantine contains msg if {
    alg := input.crypto.algorithm
    alg in phase2_classical
    now_sec > cutoff_2028_end
    now_sec <= cutoff_2032_end
    not is_valid_hybrid_or_dual
    msg := sprintf("FEGA-PQC-W02 [QUARANTINE]: %q is deprecated as of 2029-01-01; transition to pure ML-DSA-87", [alg])
}

quarantine contains msg if {
    input.crypto.algorithm in {"ML_DSA_87", "ML-DSA-87"}
    input.crypto.deterministic == true
    not input.crypto.airgapped_fault_protected
    msg := "FEGA-PQC-W03 [QUARANTINE]: Deterministic ML-DSA-87 signing used; prefer hedged signing unless fault-protected"
}

# Helper: dual signature must carry an approved PQC component AND verify both
is_valid_hybrid_or_dual if {
    input.crypto.dual_signature == true
    input.crypto.pqc_component in approved_pqc_sigs
    input.crypto.all_components_verified == true
}

# Authoritative decision output
decision := {"status": "BLOCK", "http_code": 403, "reasons": deny | quarantine} if {
    count(deny) > 0
} else := {"status": "QUARANTINE", "http_code": 202, "reasons": quarantine} if {
    count(quarantine) > 0
} else := {"status": "PASS", "http_code": 200, "reasons": []}
