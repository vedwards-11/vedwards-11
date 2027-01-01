import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = REPO_ROOT / "policy"
POLICY_FILE = POLICY_DIR / "fega_pqc.rego"

T_2026_12_31 = 1798761599
T_2027_12_31 = 1830297599
T_2028_01_01 = 1830297600
T_2028_12_31 = 1861919999
T_2029_01_01 = 1861920000
T_2032_12_31 = 1988150399
T_2033_01_01 = 1988150400


def _base_mldsa() -> dict[str, Any]:
    return {
        "evaluation_epoch_sec": T_2026_12_31,
        "crypto": {
            "algorithm": "ML-DSA-87",
            "mode": "pure",
            "context_bytes": [1, 2, 3, 4],
            "deterministic": False,
            "airgapped_fault_protected": False,
            "legacy_verify_only": False,
            "dual_signature": False,
        },
        "storage": {"signature_location": "s3_detached_sidecar"},
    }


def _opa_eval(payload: dict[str, Any]) -> dict[str, Any]:
    if not shutil.which("opa"):
        pytest.fail("opa binary not found on PATH; OPA 1.x is required")
    proc = subprocess.run(
        [
            "opa",
            "eval",
            "--format",
            "json",
            "--data",
            str(POLICY_FILE),
            "--stdin-input",
            "data.fega.runtime.verification.decision",
        ],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    results = data.get("result")
    if not results:
        pytest.fail(f"OPA returned an undefined decision: {data}")
    return results[0]["expressions"][0]["value"]


def test_native_opa_test_suite_passes() -> None:
    if not shutil.which("opa"):
        pytest.fail("opa binary not found on PATH; OPA 1.x is required")
    proc = subprocess.run(
        ["opa", "test", "-v", str(POLICY_FILE), str(POLICY_DIR / "fega_pqc_test.rego")],
        text=True,
        capture_output=True,
    )
    assert proc.returncode == 0, f"opa test failed:\n{proc.stdout}\n{proc.stderr}"


@pytest.mark.parametrize(
    ("name", "payload", "expected_status", "expected_http", "expected_prefix"),
    [
        # FEGA-PQC-001
        (
            "pqc_001_disallowed_dsa",
            {
                "evaluation_epoch_sec": T_2026_12_31,
                "crypto": {"algorithm": "DSA", "legacy_verify_only": False},
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "BLOCK",
            403,
            "FEGA-PQC-001",
        ),
        (
            "pqc_001_dilithium_legacy",
            {
                "evaluation_epoch_sec": T_2026_12_31,
                "crypto": {"algorithm": "DILITHIUM_LEGACY", "legacy_verify_only": False},
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "BLOCK",
            403,
            "FEGA-PQC-001",
        ),
        (
            "pqc_001_pairing_legacy_verify_ok",
            {
                "evaluation_epoch_sec": T_2026_12_31,
                "crypto": {"algorithm": "EC_PAIRING", "legacy_verify_only": True},
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "PASS",
            200,
            None,
        ),
        # FEGA-PQC-002
        (
            "pqc_002_p256_after_2027",
            {
                "evaluation_epoch_sec": T_2028_01_01,
                "crypto": {
                    "algorithm": "P-256",
                    "legacy_verify_only": False,
                    "dual_signature": False,
                },
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "BLOCK",
            403,
            "FEGA-PQC-002",
        ),
        (
            "pqc_002_p256_unverified_dual_still_blocked",
            {
                "evaluation_epoch_sec": T_2028_01_01,
                "crypto": {
                    "algorithm": "P-256",
                    "legacy_verify_only": False,
                    "dual_signature": True,
                    "pqc_component": "ML-DSA-87",
                    "all_components_verified": False,
                },
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "BLOCK",
            403,
            "FEGA-PQC-002",
        ),
        # FEGA-PQC-003
        (
            "pqc_003_p384_after_2032",
            {
                "evaluation_epoch_sec": T_2033_01_01,
                "crypto": {
                    "algorithm": "ECC_NIST_P384_HSM",
                    "legacy_verify_only": False,
                    "dual_signature": False,
                },
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "BLOCK",
            403,
            "FEGA-PQC-003",
        ),
        # FEGA-PQC-004
        (
            "pqc_004_hashml_sha384_blocked",
            {
                **_base_mldsa(),
                "crypto": {
                    **_base_mldsa()["crypto"],
                    "mode": "HashML-DSA",
                    "prehash_alg": "SHA-384",
                },
            },
            "BLOCK",
            403,
            "FEGA-PQC-004",
        ),
        (
            "pqc_004_hashml_shake256_512_ok",
            {
                **_base_mldsa(),
                "crypto": {
                    **_base_mldsa()["crypto"],
                    "mode": "HashML-DSA",
                    "prehash_alg": "SHAKE256-512",
                },
            },
            "PASS",
            200,
            None,
        ),
        # FEGA-PQC-005
        (
            "pqc_005_ctx_256_bytes_blocked",
            {
                **_base_mldsa(),
                "crypto": {
                    **_base_mldsa()["crypto"],
                    "context_bytes": list(range(256)),
                },
            },
            "BLOCK",
            403,
            "FEGA-PQC-005",
        ),
        (
            "pqc_005_ctx_255_bytes_ok",
            {
                **_base_mldsa(),
                "crypto": {
                    **_base_mldsa()["crypto"],
                    "context_bytes": list(range(255)),
                },
            },
            "PASS",
            200,
            None,
        ),
        # FEGA-PQC-006
        (
            "pqc_006_s3_user_metadata_blocked",
            {
                **_base_mldsa(),
                "storage": {"signature_location": "s3_user_metadata"},
            },
            "BLOCK",
            403,
            "FEGA-PQC-006",
        ),
        # FEGA-PQC-W01
        (
            "pqc_w01_ed25519_quarantine_2027",
            {
                "evaluation_epoch_sec": T_2027_12_31,
                "crypto": {
                    "algorithm": "Ed25519",
                    "legacy_verify_only": False,
                    "dual_signature": False,
                },
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "QUARANTINE",
            202,
            "FEGA-PQC-W01",
        ),
        # FEGA-PQC-W02
        (
            "pqc_w02_p384_pass_2028_end",
            {
                "evaluation_epoch_sec": T_2028_12_31,
                "crypto": {
                    "algorithm": "ECC_NIST_P384_HSM",
                    "legacy_verify_only": False,
                    "dual_signature": False,
                },
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "PASS",
            200,
            None,
        ),
        (
            "pqc_w02_p384_quarantine_2029_to_2032",
            {
                "evaluation_epoch_sec": T_2032_12_31,
                "crypto": {
                    "algorithm": "ECC_NIST_P384_HSM",
                    "legacy_verify_only": False,
                    "dual_signature": False,
                },
                "storage": {"signature_location": "s3_detached_sidecar"},
            },
            "QUARANTINE",
            202,
            "FEGA-PQC-W02",
        ),
        # FEGA-PQC-W03
        (
            "pqc_w03_deterministic_unprotected_quarantine",
            {
                **_base_mldsa(),
                "crypto": {
                    **_base_mldsa()["crypto"],
                    "deterministic": True,
                    "airgapped_fault_protected": False,
                },
            },
            "QUARANTINE",
            202,
            "FEGA-PQC-W03",
        ),
        (
            "pqc_w03_deterministic_protected_ok",
            {
                **_base_mldsa(),
                "crypto": {
                    **_base_mldsa()["crypto"],
                    "deterministic": True,
                    "airgapped_fault_protected": True,
                },
            },
            "PASS",
            200,
            None,
        ),
    ],
)
def test_fega_pqc_rules(
    name: str,
    payload: dict[str, Any],
    expected_status: str,
    expected_http: int,
    expected_prefix: Optional[str],
) -> None:
    result = _opa_eval(payload)
    assert result["status"] == expected_status, f"{name}: got {result}"
    assert result["http_code"] == expected_http, f"{name}: got {result}"
    if expected_prefix is None:
        assert result["reasons"] == [], f"{name}: unexpected reasons {result['reasons']}"
    else:
        assert any(
            r.startswith(expected_prefix) for r in result["reasons"]
        ), f"{name}: expected {expected_prefix} in {result['reasons']}"


@pytest.mark.parametrize("epoch, expected", [(1798588799, "PASS"), (1798588800, "BLOCK")])
def test_pqc_001_start(epoch, expected):
    payload = {
        "evaluation_epoch_sec": epoch,
        "crypto": {"algorithm": "DSA", "legacy_verify_only": False},
    }
    result = _opa_eval(payload)
    assert result["status"] == expected


@pytest.mark.parametrize(
    "payload",
    [
        {key: value for key, value in _base_mldsa().items() if key != "evaluation_epoch_sec"},
        {**_base_mldsa(), "evaluation_epoch_sec": "2033"},
        {**_base_mldsa(), "evaluation_epoch_sec": -1},
        {
            **_base_mldsa(),
            "crypto": {key: value for key, value in _base_mldsa()["crypto"].items()
                       if key != "legacy_verify_only"},
        },
        {**_base_mldsa(), "crypto": {**_base_mldsa()["crypto"], "legacy_verify_only": "yes"}},
    ],
)
def test_invalid_required_fields_fail_closed(payload):
    result = _opa_eval(payload)
    assert result["status"] == "BLOCK"
    assert any(reason.startswith("FEGA-PQC-INPUT") for reason in result["reasons"])


@pytest.mark.parametrize("algorithm", ["", "ML-DSA-65", "X25519", "ML-DSA-8x", "rsa-2048"])
def test_missing_or_unrecognized_algorithm_blocks_with_pqc_000(algorithm):
    payload = _base_mldsa()
    payload["crypto"]["algorithm"] = algorithm
    result = _opa_eval(payload)
    assert result["status"] == "BLOCK"
    assert result["http_code"] == 403
    assert any(reason.startswith("FEGA-PQC-000") for reason in result["reasons"])


def test_missing_algorithm_blocks_with_pqc_000():
    payload = _base_mldsa()
    del payload["crypto"]["algorithm"]
    result = _opa_eval(payload)
    assert result["status"] == "BLOCK"
    assert any(reason.startswith("FEGA-PQC-000") for reason in result["reasons"])


def test_missing_prehash_fails_closed():
    payload = _base_mldsa()
    payload["crypto"]["mode"] = "HashML-DSA"
    result = _opa_eval(payload)
    assert result["status"] == "BLOCK"
    assert any(reason.startswith("FEGA-PQC-004") for reason in result["reasons"])


def test_missing_dual_verification_fails_closed():
    payload = {
        "evaluation_epoch_sec": T_2028_01_01,
        "crypto": {
            "algorithm": "P-256",
            "legacy_verify_only": False,
            "dual_signature": True,
            "pqc_component": "ML-DSA-87",
        },
    }
    result = _opa_eval(payload)
    assert result["status"] == "BLOCK"
    assert any(reason.startswith("FEGA-PQC-002") for reason in result["reasons"])


def test_multiple_violations_and_warning_are_reported():
    payload = _base_mldsa()
    payload["crypto"]["context_bytes"] = list(range(256))
    payload["crypto"]["deterministic"] = True
    payload["storage"]["signature_location"] = "s3_user_metadata"
    result = _opa_eval(payload)
    assert result["status"] == "BLOCK"
    assert result["http_code"] == 403
    assert len(result["reasons"]) == 3
    for prefix in ("FEGA-PQC-005", "FEGA-PQC-006", "FEGA-PQC-W03"):
        assert any(reason.startswith(prefix) for reason in result["reasons"])


def test_non_mldsa_deterministic_does_not_trigger_w03():
    payload = {
        "evaluation_epoch_sec": T_2026_12_31,
        "crypto": {"algorithm": "P-384", "legacy_verify_only": False, "deterministic": True},
    }
    assert _opa_eval(payload)["status"] == "PASS"


def test_mldsa_underscore_alias_still_supported():
    payload = _base_mldsa()
    payload["crypto"]["algorithm"] = "ML_DSA_87"
    payload["crypto"]["deterministic"] = True
    result = _opa_eval(payload)
    assert result["status"] == "QUARANTINE"
    assert any(reason.startswith("FEGA-PQC-W03") for reason in result["reasons"])


@pytest.mark.parametrize("component", ["ML-DSA-87", "ML_DSA_87"])
def test_verified_dual_accepts_both_supported_component_spellings(component):
    payload = {
        "evaluation_epoch_sec": T_2028_01_01,
        "crypto": {
            "algorithm": "P-256",
            "legacy_verify_only": False,
            "dual_signature": True,
            "pqc_component": component,
            "all_components_verified": True,
        },
    }
    assert _opa_eval(payload)["status"] == "PASS"


def test_undefined_decision_has_clear_error(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/opa")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout="{}", stderr=""),
    )
    with pytest.raises(pytest.fail.Exception, match="undefined decision"):
        _opa_eval(_base_mldsa())
