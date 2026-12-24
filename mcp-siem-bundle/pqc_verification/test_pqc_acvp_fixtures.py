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


@pytest.fixture
def pinned_acvp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(acvp, "ACVP_ROOT", tmp_path)
    monkeypatch.setattr(acvp, "PIN_MANIFEST", None)
    acvp.PINNED_VECTOR_DIGESTS.clear()
    root = tmp_path
    pins = {}
    pin_data = {}
    km_folder = "ML-KEM-encapDecap-FIPS203"
    prompt = {"testGroups": [{"tgId": 1, "function": "encapsulationKeyCheck",
                              "parameterSet": "ML-KEM-768",
                              "tests": [{"tcId": 1, "ek": "00"}]}]}
    expected = {"testGroups": [{"tgId": 1, "tests": [{"tcId": 1, "testPassed": True}]}]}
    km_pins, _ = write_fixture(root, km_folder, prompt, expected)
    pins.update(km_pins)
    pin_data.update({str(path): digest for path, digest in km_pins.items()})

    dsa_folder = "ML-DSA-sigGen-FIPS204"
    prompt = {"testGroups": [{"tgId": 2, "parameterSet": "ML-DSA-44",
                              "deterministic": True, "signatureInterface": "internal",
                              "tests": [{"tcId": 2, "sk": "00", "message": "00"}]}]}
    expected = {"testGroups": [{"tgId": 2, "tests": [{"tcId": 2, "signature": "7369676e6174757265"}]}]}
    dsa_pins, _ = write_fixture(root, dsa_folder, prompt, expected)
    pins.update(dsa_pins)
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
    expected_path = pinned_acvp / "ML-KEM-encapDecap-FIPS203" / "expectedResults.json"
    prompt = json.loads(prompt_path.read_text())
    prompt["testGroups"][0]["function"] = "futureFunction"
    prompt_path.write_text(json.dumps(prompt))
    expected = json.loads(expected_path.read_text())
    manifest = json.loads(acvp.PIN_MANIFEST.read_text())
    for path_key in (str(prompt_path.resolve()), str(expected_path.resolve())):
        manifest["files"][path_key] = hashlib.sha256(Path(path_key).read_bytes()).hexdigest()
    acvp.PIN_MANIFEST.write_text(json.dumps(manifest))
    records = acvp.replay_ml_kem_encap_decap(PassingAdapter())
    assert records[0].status == "FAIL"
    with pytest.raises(AssertionError):
        acvp.assert_zero_drift(records)


def test_adapter_exception_is_failure(pinned_acvp):
    class Broken(PassingAdapter):
        def ml_kem_encap_key_check(self, param_set, ek):
            raise RuntimeError("adapter unavailable")

    records = acvp.replay_ml_kem_encap_decap(Broken())
    assert records[0].status == "FAIL"
    assert records[0].mismatched_fields == ["exception"]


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
