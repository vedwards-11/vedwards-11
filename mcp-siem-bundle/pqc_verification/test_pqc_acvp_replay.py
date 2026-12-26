"""Pinned NIST ACVP replay harness for FIPS 203 and FIPS 204.

The harness deliberately fails every unsupported or incomplete case. It does not
infer conformance from a passing subset. Supply a production adapter fixture
and a pinned vector manifest with ACVP_ROOT and ACVP_PIN_MANIFEST.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pytest

ACVP_ROOT = Path(os.environ.get("ACVP_ROOT", "./acvp_vectors/gen-val/json-files"))
PIN_MANIFEST = Path(os.environ["ACVP_PIN_MANIFEST"]) if os.getenv("ACVP_PIN_MANIFEST") else None
EXPECTED_VECTOR_FAMILIES = {
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
}
ML_KEM_PARAMETER_SETS = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
ML_KEM_ENCAP_DECAP_PROFILE = {
    (parameter_set, function)
    for parameter_set in ML_KEM_PARAMETER_SETS
    for function in {
        "encapsulation",
        "decapsulation",
        "encapsulationKeyCheck",
        "decapsulationKeyCheck",
    }
}
PINNED_VECTOR_DIGESTS: dict[str, str] = {}


@dataclass
class EvidenceRecord:
    suite: str
    tc_id: int
    tg_id: int
    status: str
    mismatched_fields: list[str] = field(default_factory=list)
    detail: str = ""


class PQCAdapter(Protocol):
    def ml_kem_keygen_internal(self, param_set: str, d: bytes, z: bytes) -> tuple[bytes, bytes]: ...
    def ml_kem_encaps_internal(self, param_set: str, ek: bytes, m: bytes) -> tuple[bytes, bytes]: ...
    def ml_kem_decaps_internal(self, param_set: str, dk: bytes, c: bytes) -> bytes: ...
    def ml_kem_encap_key_check(self, param_set: str, ek: bytes) -> bool: ...
    def ml_kem_decap_key_check(self, param_set: str, dk: bytes) -> bool: ...
    def ml_dsa_keygen_internal(self, param_set: str, seed: bytes) -> tuple[bytes, bytes]: ...
    def ml_dsa_sign_internal(self, param_set: str, sk: bytes, message: bytes,
                              rnd: bytes | None, deterministic: bool) -> bytes: ...
    def ml_dsa_verify_internal(self, param_set: str, pk: bytes, message: bytes,
                               signature: bytes) -> bool: ...


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _test_nodes(group: dict[str, Any]) -> list[dict[str, Any]]:
    if "tests" in group:
        return group["tests"]
    if "testCases" in group:
        return group["testCases"]
    return []


def verify_vector_pins(prompt_path: Path, expected_path: Path) -> dict[str, str]:
    if PIN_MANIFEST is None:
        pytest.fail("ACVP_PIN_MANIFEST is required; vector digest pinning is not optional.")
    if not PIN_MANIFEST.is_file():
        pytest.fail(f"Missing vector pin manifest: {PIN_MANIFEST}")
    try:
        manifest = json.loads(PIN_MANIFEST.read_text(encoding="utf-8"),
                              object_pairs_hook=_unique_json_pairs,
                              parse_constant=_reject_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        pytest.fail(f"Invalid vector pin manifest: {exc}")

    expected = manifest if isinstance(manifest, dict) else {}
    if "files" in expected:
        expected = expected["files"]
    if not isinstance(expected, dict):
        pytest.fail("Vector pin manifest must map relative paths or absolute paths to SHA-256 hex")

    digests: dict[str, str] = {}
    for path in (prompt_path, expected_path):
        absolute = str(path.resolve())
        relative = None
        try:
            relative = path.resolve().relative_to(ACVP_ROOT.resolve()).as_posix()
        except ValueError:
            pass
        pinned = expected.get(absolute) or (expected.get(relative) if relative else None)
        actual = sha256_file(path)
        if (not isinstance(pinned, str) or len(pinned) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in pinned)):
            pytest.fail(f"No valid pinned SHA-256 for {path}")
        if pinned.lower() != actual.lower():
            pytest.fail(f"ACVP vector digest mismatch for {path}: pinned={pinned}, actual={actual}")
        digests[absolute] = actual
    return digests


def load_acvp_pair(folder: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    prompt_path = ACVP_ROOT / folder / "prompt.json"
    expected_path = ACVP_ROOT / folder / "expectedResults.json"
    if not prompt_path.is_file() or not expected_path.is_file():
        pytest.fail(f"Missing pinned ACVP corpus files in {ACVP_ROOT / folder}")
    try:
        prompt = json.loads(prompt_path.read_text(encoding="utf-8"),
                            object_pairs_hook=_unique_json_pairs,
                            parse_constant=_reject_json_constant)
        expected = json.loads(expected_path.read_text(encoding="utf-8"),
                              object_pairs_hook=_unique_json_pairs,
                              parse_constant=_reject_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        pytest.fail(f"Unreadable ACVP corpus in {folder}: {exc}")
    digests = verify_vector_pins(prompt_path, expected_path)
    PINNED_VECTOR_DIGESTS.update(digests)
    report_path = os.environ.get("ACVP_PIN_REPORT")
    if report_path:
        vector_hashes = {}
        for absolute, digest in sorted(PINNED_VECTOR_DIGESTS.items()):
            try:
                name = Path(absolute).relative_to(ACVP_ROOT.resolve()).as_posix()
            except ValueError:
                name = Path(absolute).name
            vector_hashes[name] = digest
        report = {
            "vector_sha256": vector_hashes,
            "pin_manifest_sha256": sha256_file(PIN_MANIFEST),
        }
        Path(report_path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return prompt, expected, digests


def index_expected(expected: dict[str, Any]) -> dict[tuple[int, int], dict[str, Any]]:
    index: dict[tuple[int, int], dict[str, Any]] = {}
    seen_groups: set[int] = set()
    for group in expected.get("testGroups", []):
        tg_id = group["tgId"]
        if tg_id in seen_groups:
            pytest.fail(f"Duplicate expected ACVP test group: tgId={tg_id}")
        seen_groups.add(tg_id)
        for test in _test_nodes(group):
            tc_id = test["tcId"]
            key = (tg_id, tc_id)
            if key in index:
                pytest.fail(f"Duplicate expected ACVP case: tgId={tg_id}, tcId={tc_id}")
            index[key] = test
    return index


def prompt_index(prompt: dict[str, Any]) -> set[tuple[int, int]]:
    index = set()
    seen_groups: set[int] = set()
    for group in prompt.get("testGroups", []):
        tg_id = group["tgId"]
        if tg_id in seen_groups:
            pytest.fail(f"Duplicate prompt ACVP test group: tgId={tg_id}")
        seen_groups.add(tg_id)
        for test in _test_nodes(group):
            key = (tg_id, test["tcId"])
            if key in index:
                pytest.fail(f"Duplicate prompt ACVP case: tgId={tg_id}, tcId={test['tcId']}")
            index.add(key)
    return index


def compare_hex(actual: bytes, expected_hex: str) -> bool:
    if not isinstance(expected_hex, str):
        return False
    try:
        return hmac.compare_digest(actual, bytes.fromhex(expected_hex))
    except (TypeError, ValueError):
        return False


def record_failure(suite: str, tg_id: int, tc_id: int, mismatched: list[str],
                   detail: str = "") -> EvidenceRecord:
    return EvidenceRecord(suite, tc_id, tg_id, "FAIL", mismatched, detail)


def _expected_boolean(expected: dict[str, Any]) -> bool:
    value = expected.get("testPassed")
    if type(value) is not bool:
        raise ValueError("Expected testPassed must be a JSON boolean")
    return value


def _validate_ml_kem_encap_decap_profile(prompt: dict[str, Any]) -> None:
    observed: set[tuple[str, str]] = set()
    for group in prompt.get("testGroups", []):
        parameter_set = group.get("parameterSet")
        function = group.get("function")
        if (parameter_set, function) not in ML_KEM_ENCAP_DECAP_PROFILE:
            pytest.fail(
                f"Unsupported ML-KEM encap/decap profile entry: "
                f"{parameter_set!r}/{function!r}")
        if not _test_nodes(group):
            pytest.fail(
                f"Empty ML-KEM encap/decap group: {parameter_set}/{function}")
        observed.add((parameter_set, function))
    missing = ML_KEM_ENCAP_DECAP_PROFILE - observed
    if missing:
        pytest.fail(
            "Incomplete ML-KEM encap/decap corpus profile; missing "
            + ", ".join(f"{parameter_set}/{function}"
                        for parameter_set, function in sorted(missing)))


def replay_ml_kem_keygen(adapter: PQCAdapter) -> list[EvidenceRecord]:
    prompt, expected, _ = load_acvp_pair("ML-KEM-keyGen-FIPS203")
    exp_index = index_expected(expected)
    prompt_cases = prompt_index(prompt)
    if prompt_cases != set(exp_index):
        pytest.fail("Prompt/expected ML-KEM keyGen case sets differ")
    records: list[EvidenceRecord] = []
    for group in prompt["testGroups"]:
        tg_id = group["tgId"]
        param_set = group["parameterSet"]
        key_format = group.get("keyFormat")
        supported_key_format = "keyFormat" not in group or key_format == "seed"
        for test in _test_nodes(group):
            tc_id = test["tcId"]
            exp = exp_index[(tg_id, tc_id)]
            mismatched: list[str] = []
            detail = ""
            try:
                if supported_key_format and "d" in test and "z" in test:
                    ek, dk = adapter.ml_kem_keygen_internal(
                        param_set, bytes.fromhex(test["d"]), bytes.fromhex(test["z"]))
                elif supported_key_format:
                    mismatched.append("d/z")
                    detail = "Missing keygen seed material"
                else:
                    mismatched.append("keyFormat/d/z")
                    detail = f"Unsupported keyFormat: {key_format}"
                    ek = dk = b""
                if not mismatched:
                    if not compare_hex(ek, exp["ek"]):
                        mismatched.append("ek")
                    if not compare_hex(dk, exp["dk"]):
                        mismatched.append("dk")
            except Exception as exc:
                mismatched.append("exception")
                detail = type(exc).__name__
            records.append(EvidenceRecord("ML-KEM-keyGen", tc_id, tg_id,
                                          "PASS" if not mismatched else "FAIL",
                                          mismatched, detail))
    return records


def replay_ml_kem_encap_decap(adapter: PQCAdapter) -> list[EvidenceRecord]:
    prompt, expected, _ = load_acvp_pair("ML-KEM-encapDecap-FIPS203")
    _validate_ml_kem_encap_decap_profile(prompt)
    exp_index = index_expected(expected)
    prompt_cases = prompt_index(prompt)
    if prompt_cases != set(exp_index):
        pytest.fail("Prompt/expected ACVP case sets differ: missing or extra test cases")
    records: list[EvidenceRecord] = []

    for group in prompt["testGroups"]:
        tg_id = group["tgId"]
        function = group["function"]
        param_set = group["parameterSet"]
        for test in _test_nodes(group):
            tc_id = test["tcId"]
            exp = exp_index[(tg_id, tc_id)]
            mismatched: list[str] = []
            detail = ""
            try:
                if function == "encapsulation":
                    c, k = adapter.ml_kem_encaps_internal(param_set,
                                                          bytes.fromhex(test["ek"]),
                                                          bytes.fromhex(test["m"]))
                    if not compare_hex(c, exp["c"]):
                        mismatched.append("c")
                    if not compare_hex(k, exp["k"]):
                        mismatched.append("k")
                elif function == "decapsulation":
                    if "dk" in test:
                        dk = bytes.fromhex(test["dk"])
                    elif "d" in test and "z" in test:
                        _, dk = adapter.ml_kem_keygen_internal(
                            param_set, bytes.fromhex(test["d"]), bytes.fromhex(test["z"]))
                    else:
                        mismatched.append("dk/d/z")
                        detail = "Missing key material"
                        dk = b""
                    if not mismatched:
                        k = adapter.ml_kem_decaps_internal(param_set, dk, bytes.fromhex(test["c"]))
                        if not compare_hex(k, exp["k"]):
                            mismatched.append("k")
                elif function == "encapsulationKeyCheck":
                    passed = adapter.ml_kem_encap_key_check(param_set, bytes.fromhex(test["ek"]))
                    if not isinstance(passed, bool) or passed is not _expected_boolean(exp):
                        mismatched.append("testPassed")
                elif function == "decapsulationKeyCheck":
                    passed = adapter.ml_kem_decap_key_check(param_set, bytes.fromhex(test["dk"]))
                    if not isinstance(passed, bool) or passed is not _expected_boolean(exp):
                        mismatched.append("testPassed")
                else:
                    mismatch = record_failure("ML-KEM-encapDecap", tg_id, tc_id,
                                              ["supportedFunction"], f"Unsupported function: {function}")
                    records.append(mismatch)
                    continue
            except Exception as exc:
                mismatched.append("exception")
                detail = type(exc).__name__

            records.append(EvidenceRecord(
                "ML-KEM-encapDecap", tc_id, tg_id,
                "PASS" if not mismatched else "FAIL", mismatched, detail))
    return records


def replay_ml_dsa_keygen(adapter: PQCAdapter) -> list[EvidenceRecord]:
    prompt, expected, _ = load_acvp_pair("ML-DSA-keyGen-FIPS204")
    exp_index = index_expected(expected)
    prompt_cases = prompt_index(prompt)
    if prompt_cases != set(exp_index):
        pytest.fail("Prompt/expected ML-DSA keyGen case sets differ")
    records: list[EvidenceRecord] = []
    for group in prompt["testGroups"]:
        tg_id = group["tgId"]
        param_set = group["parameterSet"]
        key_format = group.get("keyFormat")
        if key_format not in {"seed", None}:
            for test in _test_nodes(group):
                records.append(record_failure("ML-DSA-keyGen", tg_id, test["tcId"],
                                              ["keyFormat"],
                                              f"Unsupported keyFormat: {key_format}"))
            continue
        for test in _test_nodes(group):
            tc_id = test["tcId"]
            exp = exp_index[(tg_id, tc_id)]
            seed_hex = test.get("seed", test.get("xi"))
            mismatched: list[str] = []
            detail = ""
            try:
                if not isinstance(seed_hex, str):
                    mismatched.append("seed/xi")
                    pk = sk = b""
                else:
                    pk, sk = adapter.ml_dsa_keygen_internal(param_set, bytes.fromhex(seed_hex))
                if not mismatched:
                    if not compare_hex(pk, exp["pk"]):
                        mismatched.append("pk")
                    if not compare_hex(sk, exp["sk"]):
                        mismatched.append("sk")
            except Exception as exc:
                mismatched.append("exception")
                detail = f"{type(exc).__name__}: {exc}"
            records.append(EvidenceRecord("ML-DSA-keyGen", tc_id, tg_id,
                                          "PASS" if not mismatched else "FAIL",
                                          mismatched, detail))
    return records



_HASHML_DSA_OIDS: dict[str, tuple[str, bytes, int | None]] = {
    "SHA2-224": ("sha224", bytes.fromhex("0609608648016503040204"), None),
    "SHA2-256": ("sha256", bytes.fromhex("0609608648016503040201"), None),
    "SHA2-384": ("sha384", bytes.fromhex("0609608648016503040202"), None),
    "SHA2-512": ("sha512", bytes.fromhex("0609608648016503040203"), None),
    "SHA2-512/224": ("sha512_224", bytes.fromhex("0609608648016503040205"), None),
    "SHA2-512/256": ("sha512_256", bytes.fromhex("0609608648016503040206"), None),
    "SHA3-224": ("sha3_224", bytes.fromhex("0609608648016503040207"), None),
    "SHA3-256": ("sha3_256", bytes.fromhex("0609608648016503040208"), None),
    "SHA3-384": ("sha3_384", bytes.fromhex("0609608648016503040209"), None),
    "SHA3-512": ("sha3_512", bytes.fromhex("060960864801650304020a"), None),
    "SHAKE-128": ("shake_128", bytes.fromhex("060960864801650304020b"), 32),
    "SHAKE-256": ("shake_256", bytes.fromhex("060960864801650304020c"), 64),
}


def _external_ml_dsa_message(group: dict[str, Any], test: dict[str, Any]) -> bytes:
    ctx = bytes.fromhex(test.get("context", "")) if test.get("context") else b""
    if len(ctx) > 255:
        raise ValueError("ML-DSA context exceeds 255 bytes")
    msg = bytes.fromhex(test["message"])
    pre_hash = group.get("preHash")
    if pre_hash == "pure":
        return b"\x00" + bytes([len(ctx)]) + ctx + msg
    if pre_hash == "preHash":
        alg_name = test.get("hashAlg") or group.get("hashAlg")
        if alg_name not in _HASHML_DSA_OIDS:
            raise ValueError(f"Unsupported HashML-DSA hashAlg: {alg_name}")
        py_name, oid_der, xof_len = _HASHML_DSA_OIDS[alg_name]
        h = hashlib.new(py_name, msg)
        digest = h.digest(xof_len) if xof_len is not None else h.digest()
        return b"\x01" + bytes([len(ctx)]) + ctx + oid_der + digest
    raise ValueError(f"Unsupported external preHash mode: {pre_hash}")


def replay_ml_dsa_siggen(adapter: PQCAdapter) -> list[EvidenceRecord]:
    prompt, expected, _ = load_acvp_pair("ML-DSA-sigGen-FIPS204")
    exp_index = index_expected(expected)
    prompt_cases = prompt_index(prompt)
    if prompt_cases != set(exp_index):
        pytest.fail("Prompt/expected ACVP case sets differ")
    records: list[EvidenceRecord] = []

    for group in prompt["testGroups"]:
        tg_id = group["tgId"]
        param_set = group["parameterSet"]
        deterministic = group.get("deterministic")
        if type(deterministic) is not bool:
            for test in _test_nodes(group):
                records.append(record_failure("ML-DSA-sigGen", tg_id, test["tcId"],
                                              ["deterministic"], "Missing boolean deterministic flag"))
            continue
        sig_iface = group.get("signatureInterface")
        if sig_iface not in ("internal", "external"):
            for test in _test_nodes(group):
                records.append(record_failure("ML-DSA-sigGen", tg_id, test["tcId"],
                                              ["signatureInterface"],
                                              f"Unsupported signature interface: {sig_iface}"))
            continue
        for test in _test_nodes(group):
            tc_id = test["tcId"]
            exp = exp_index[(tg_id, tc_id)]
            mismatched: list[str] = []
            detail = ""
            try:
                if deterministic:
                    rnd = None
                elif "rnd" in test:
                    rnd = bytes.fromhex(test["rnd"])
                elif "random" in test:
                    rnd = bytes.fromhex(test["random"])
                else:
                    raise ValueError("Missing randomness for non-deterministic signature test")
                sig = adapter.ml_dsa_sign_internal(param_set, bytes.fromhex(test["sk"]),
                                                   (_external_ml_dsa_message(group, test) if sig_iface == "external" else (bytes.fromhex(test["mu"]) if group.get("externalMu") else bytes.fromhex(test["message"]))), rnd, deterministic, **({"external_mu": True} if group.get("externalMu") else {}))
                if not compare_hex(sig, exp["signature"]):
                    mismatched.append("signature")
            except Exception as exc:
                mismatched.append("exception")
                detail = type(exc).__name__
            records.append(EvidenceRecord("ML-DSA-sigGen", tc_id, tg_id,
                                          "PASS" if not mismatched else "FAIL",
                                          mismatched, detail))
    return records


def replay_ml_dsa_sigver(adapter: PQCAdapter) -> list[EvidenceRecord]:
    prompt, expected, _ = load_acvp_pair("ML-DSA-sigVer-FIPS204")
    exp_index = index_expected(expected)
    prompt_cases = prompt_index(prompt)
    if prompt_cases != set(exp_index):
        pytest.fail("Prompt/expected ACVP case sets differ")
    records: list[EvidenceRecord] = []
    for group in prompt["testGroups"]:
        tg_id = group["tgId"]
        param_set = group["parameterSet"]
        sig_iface = group.get("signatureInterface")
        if sig_iface not in ("internal", "external"):
            for test in _test_nodes(group):
                records.append(record_failure("ML-DSA-sigVer", tg_id, test["tcId"],
                                              ["signatureInterface"],
                                              f"Unsupported signature interface: {sig_iface}"))
            continue
        for test in _test_nodes(group):
            tc_id = test["tcId"]
            exp = exp_index[(tg_id, tc_id)]
            mismatched: list[str] = []
            detail = ""
            try:
                ok = adapter.ml_dsa_verify_internal(param_set, bytes.fromhex(test["pk"]),
                                                    (_external_ml_dsa_message(group, test) if sig_iface == "external" else (bytes.fromhex(test["mu"]) if group.get("externalMu") else bytes.fromhex(test["message"]))),
                                                    bytes.fromhex(test["signature"]), **({"external_mu": True} if group.get("externalMu") else {}))
                if not isinstance(ok, bool) or ok is not _expected_boolean(exp):
                    mismatched.append("testPassed")
            except Exception as exc:
                mismatched.append("exception")
                detail = type(exc).__name__
            records.append(EvidenceRecord("ML-DSA-sigVer", tc_id, tg_id,
                                          "PASS" if not mismatched else "FAIL",
                                          mismatched, detail))
    return records


def assert_zero_drift(records: list[EvidenceRecord]) -> None:
    assert records, "No ACVP test cases were executed"
    failures = [record for record in records if record.status != "PASS"]
    assert not failures, (
        f"{len(failures)} / {len(records)} ACVP cases failed or unsupported. "
        f"Sample={failures[:5]!r}")


def test_fips203_ml_kem_keygen(pqc_adapter: PQCAdapter) -> None:
    assert_zero_drift(replay_ml_kem_keygen(pqc_adapter))


def test_fips203_ml_kem_encap_decap(pqc_adapter: PQCAdapter) -> None:
    assert_zero_drift(replay_ml_kem_encap_decap(pqc_adapter))


def test_fips204_ml_dsa_keygen(pqc_adapter: PQCAdapter) -> None:
    assert_zero_drift(replay_ml_dsa_keygen(pqc_adapter))


def test_fips204_ml_dsa_siggen(pqc_adapter: PQCAdapter) -> None:
    assert_zero_drift(replay_ml_dsa_siggen(pqc_adapter))


def test_fips204_ml_dsa_sigver(pqc_adapter: PQCAdapter) -> None:
    assert_zero_drift(replay_ml_dsa_sigver(pqc_adapter))
