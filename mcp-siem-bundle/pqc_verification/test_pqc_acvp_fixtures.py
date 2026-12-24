"""Offline tests for the ACVP harness evidence contract."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

import test_pqc_acvp_replay as acvp


class PassingAdapter:
    def ml_dsa_keygen_internal(self, param_set, seed):
        return b"public", b"secret"

    def ml_kem_keygen_internal(self, param_set, d, z):
        return b"ek", b"dk"

    def ml_kem_encaps_internal(self, param_set, ek, m):
        return b"ct", b"ss"

    def ml_kem_decaps_internal(self, param_set, dk, c):
        return b"ss"

    def ml_kem_encap_key_check(self, param_set, ek):
        return True

    def ml_kem_decap_key_check(self, param_set, dk):
        return True

    def ml_dsa_sign_internal(self, param_set, sk, message, rnd, deterministic):
        return b"signature"

    def ml_dsa_verify_internal(self, param_set, pk, message, signature):
        return True


def write_fixture(root: Path, folder: str, prompt: dict, expected: dict) -> tuple[dict, Path]:
    target = root / folder
    target.mkdir(parents=True)
    prompt_path = target / "prompt.json"
    expected_path = target / "expectedResults.json"
    prompt_path.write_text(json.dumps(prompt, sort_keys=True))
    expected_path.write_text(json.dumps(expected, sort_keys=True))
    return {
        str(prompt_path.resolve()): hashlib.sha256(prompt_path.read_bytes()).hexdigest(),
        str(expected_path.resolve()): hashlib.sha256(expected_path.read_bytes()).hexdigest(),
    }, target


def repin(acvp_root: Path, folder: str) -> None:
    manifest = json.loads(acvp.PIN_MANIFEST.read_text())
    for name in ("prompt.json", "expectedResults.json"):
        path = acvp_root / folder / name
        manifest["files"][str(path.resolve())] = hashlib.sha256(path.read_bytes()).hexdigest()
    acvp.PIN_MANIFEST.write_text(json.dumps(manifest))


@pytest.fixture
def pinned_acvp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(acvp, "ACVP_ROOT", tmp_path)
    monkeypatch.setattr(acvp, "PIN_MANIFEST", None)
    acvp.PINNED_VECTOR_DIGESTS.clear()
    root = tmp_path
    pin_data = {}

    dsa_folder = "ML-DSA-sigGen-FIPS204"
    prompt = {"testGroups": [{"tgId": 2, "parameterSet": "ML-DSA-44",
                              "deterministic": True, "signatureInterface": "internal",
                              "tests": [{"tcId": 2, "sk": "00", "message": "00"}]}]}
    expected = {"testGroups": [{"tgId": 2, "tests": [{"tcId": 2, "signature": "7369676e6174757265"}]}]}
    dsa_pins, _ = write_fixture(root, dsa_folder, prompt, expected)
    pin_data.update(dsa_pins)

    ver_folder = "ML-DSA-sigVer-FIPS204"
    prompt = {"testGroups": [{"tgId": 3, "parameterSet": "ML-DSA-44",
                              "signatureInterface": "internal",
                              "tests": [{"tcId": 3, "pk": "00", "message": "00", "signature": "00"}]}]}
    expected = {"testGroups": [{"tgId": 3, "tests": [{"tcId": 3, "testPassed": True}]}]}
    ver_pins, _ = write_fixture(root, ver_folder, prompt, expected)
    pin_data.update(ver_pins)

    km_key_folder = "ML-KEM-keyGen-FIPS203"
    prompt = {"testGroups": [{"tgId": 11, "parameterSet": "ML-KEM-768",
                              "keyFormat": "seed",
                              "tests": [{"tcId": 11, "d": "00", "z": "00"}]}]}
    expected = {"testGroups": [{"tgId": 11, "tests": [{"tcId": 11,
                                                        "ek": "656b", "dk": "646b"}]}]}
    km_key_pins, _ = write_fixture(root, km_key_folder, prompt, expected)
    pin_data.update(km_key_pins)

    operations = {
        "encapsulation": (
            {"ek": "00", "m": "00"}, {"c": "6374", "k": "7373"}),
        "decapsulation": (
            {"dk": "00", "c": "00"}, {"k": "7373"}),
        "encapsulationKeyCheck": (
            {"ek": "00"}, {"testPassed": True}),
        "decapsulationKeyCheck": (
            {"dk": "00"}, {"testPassed": True}),
    }
    groups = []
    expected_groups = []
    case_id = 20
    for parameter_set in sorted(acvp.ML_KEM_PARAMETER_SETS):
        for function, (test_values, expected_values) in operations.items():
            groups.append({
                "tgId": case_id,
                "function": function,
                "parameterSet": parameter_set,
                "tests": [{"tcId": case_id, **test_values}],
            })
            expected_groups.append({
                "tgId": case_id,
                "tests": [{"tcId": case_id, **expected_values}],
            })
            case_id += 1
    prompt = {"testGroups": groups}
    expected = {"testGroups": expected_groups}
    km_folder = "ML-KEM-encapDecap-FIPS203"
    km_pins, _ = write_fixture(root, km_folder, prompt, expected)
    pin_data.update(km_pins)

    dsa_key_folder = "ML-DSA-keyGen-FIPS204"
    prompt = {"testGroups": [{"tgId": 12, "parameterSet": "ML-DSA-44",
                              "keyFormat": "seed",
                              "tests": [{"tcId": 12, "seed": "00"}]}]}
    expected = {"testGroups": [{"tgId": 12, "tests": [{"tcId": 12,
                                                        "pk": "7075626c6963",
                                                        "sk": "736563726574"}]}]}
    dsa_key_pins, _ = write_fixture(root, dsa_key_folder, prompt, expected)
    pin_data.update(dsa_key_pins)

    manifest = tmp_path / "pins.json"
    manifest.write_text(json.dumps({"files": pin_data}))
    acvp.PIN_MANIFEST = manifest
    return root


def test_passes_pinned_vectors(pinned_acvp):
    adapter = PassingAdapter()
    acvp.assert_zero_drift(acvp.replay_ml_kem_keygen(adapter))
    acvp.assert_zero_drift(acvp.replay_ml_kem_encap_decap(adapter))
    acvp.assert_zero_drift(acvp.replay_ml_dsa_keygen(adapter))
    acvp.assert_zero_drift(acvp.replay_ml_dsa_siggen(adapter))
    acvp.assert_zero_drift(acvp.replay_ml_dsa_sigver(adapter))


def test_pin_replacement_fails(pinned_acvp, monkeypatch):
    prompt = pinned_acvp / "ML-KEM-encapDecap-FIPS203" / "prompt.json"
    prompt.write_text(prompt.read_text() + " ")
    with pytest.raises(pytest.fail.Exception):
        acvp.replay_ml_kem_encap_decap(PassingAdapter())


def test_missing_vector_fails(pinned_acvp):
    (pinned_acvp / "ML-KEM-encapDecap-FIPS203" / "prompt.json").unlink()
    with pytest.raises(pytest.fail.Exception):
        acvp.replay_ml_kem_encap_decap(PassingAdapter())


def test_unsupported_function_is_failure(pinned_acvp):
    prompt_path = pinned_acvp / "ML-KEM-encapDecap-FIPS203" / "prompt.json"
    prompt = json.loads(prompt_path.read_text())
    prompt["testGroups"][0]["function"] = "futureFunction"
    prompt_path.write_text(json.dumps(prompt))
    repin(pinned_acvp, "ML-KEM-encapDecap-FIPS203")
    with pytest.raises(pytest.fail.Exception, match="Unsupported ML-KEM encap/decap profile"):
        acvp.replay_ml_kem_encap_decap(PassingAdapter())


def test_adapter_exception_is_failure(pinned_acvp):
    class Broken(PassingAdapter):
        def ml_kem_encap_key_check(self, param_set, ek):
            raise RuntimeError("adapter unavailable")

    records = acvp.replay_ml_kem_encap_decap(Broken())
    failed = [record for record in records if record.mismatched_fields == ["exception"]]
    assert len(failed) == 3


def test_keygen_without_key_format_accepts_d_and_z(pinned_acvp):
    folder = "ML-KEM-keyGen-FIPS203"
    prompt_path = pinned_acvp / folder / "prompt.json"
    prompt = json.loads(prompt_path.read_text())
    prompt["testGroups"][0].pop("keyFormat")
    prompt_path.write_text(json.dumps(prompt))
    repin(pinned_acvp, folder)

    acvp.assert_zero_drift(acvp.replay_ml_kem_keygen(PassingAdapter()))


def test_keygen_rejects_unknown_explicit_key_format(pinned_acvp):
    folder = "ML-KEM-keyGen-FIPS203"
    prompt_path = pinned_acvp / folder / "prompt.json"
    prompt = json.loads(prompt_path.read_text())
    prompt["testGroups"][0]["keyFormat"] = "futureFormat"
    prompt_path.write_text(json.dumps(prompt))
    repin(pinned_acvp, folder)

    records = acvp.replay_ml_kem_keygen(PassingAdapter())
    assert records[0].status == "FAIL"
    assert records[0].detail == "Unsupported keyFormat: futureFormat"


def test_keygen_rejects_explicit_null_key_format(pinned_acvp):
    folder = "ML-KEM-keyGen-FIPS203"
    prompt_path = pinned_acvp / folder / "prompt.json"
    prompt = json.loads(prompt_path.read_text())
    prompt["testGroups"][0]["keyFormat"] = None
    prompt_path.write_text(json.dumps(prompt))
    repin(pinned_acvp, folder)

    records = acvp.replay_ml_kem_keygen(PassingAdapter())
    assert records[0].status == "FAIL"
    assert records[0].detail == "Unsupported keyFormat: None"


def test_encap_decap_requires_complete_approved_profile(pinned_acvp):
    folder = "ML-KEM-encapDecap-FIPS203"
    prompt_path = pinned_acvp / folder / "prompt.json"
    prompt = json.loads(prompt_path.read_text())
    prompt["testGroups"] = [
        group for group in prompt["testGroups"]
        if group["function"] in {"encapsulationKeyCheck", "decapsulationKeyCheck"}
    ]
    prompt_path.write_text(json.dumps(prompt))
    repin(pinned_acvp, folder)

    with pytest.raises(pytest.fail.Exception, match="Incomplete ML-KEM encap/decap corpus profile"):
        acvp.replay_ml_kem_encap_decap(PassingAdapter())


def test_pin_report_records_every_family(pinned_acvp, monkeypatch):
    report_path = pinned_acvp / "pin-report.json"
    monkeypatch.setenv("ACVP_PIN_REPORT", str(report_path))
    adapter = PassingAdapter()
    acvp.replay_ml_kem_keygen(adapter)
    acvp.replay_ml_kem_encap_decap(adapter)
    acvp.replay_ml_dsa_keygen(adapter)
    acvp.replay_ml_dsa_siggen(adapter)
    acvp.replay_ml_dsa_sigver(adapter)
    report = json.loads(report_path.read_text())
    assert len(report["vector_sha256"]) == 10
    assert len(report["pin_manifest_sha256"]) == 64
