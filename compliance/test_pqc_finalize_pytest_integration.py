"""Scoped offline integration test for the finalizer's real pytest replay."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "run_pqc_finalize.zsh"
REPLAY = ROOT / "mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py"
FAMILIES = (
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
)
EXPECTED_TESTS = {
    "test_fips203_ml_kem_keygen",
    "test_fips203_ml_kem_encap_decap",
    "test_fips204_ml_dsa_keygen",
    "test_fips204_ml_dsa_siggen",
    "test_fips204_ml_dsa_sigver",
}
PYTEST_AVAILABLE = importlib.util.find_spec("pytest") is not None


def _write_pair(root: Path, folder: str, prompt: dict, expected: dict) -> dict[str, str]:
    directory = root / folder
    directory.mkdir(parents=True)
    hashes = {}
    for name, content in (("prompt.json", prompt), ("expectedResults.json", expected)):
        path = directory / name
        path.write_text(json.dumps(content, sort_keys=True) + "\n", encoding="utf-8")
        hashes[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _write_corpus(root: Path, manifest_path: Path) -> None:
    files = {}
    files.update(_write_pair(root, FAMILIES[0], {
        "testGroups": [{"tgId": 11, "parameterSet": "ML-KEM-768", "keyFormat": "seed",
                        "tests": [{"tcId": 11, "d": "00", "z": "00"}]}],
    }, {
        "testGroups": [{"tgId": 11, "tests": [{"tcId": 11, "ek": "656b", "dk": "646b"}]}],
    }))

    operations = (
        ("encapsulation", {"ek": "00", "m": "00"}, {"c": "6374", "k": "7373"}),
        ("decapsulation", {"dk": "00", "c": "00"}, {"k": "7373"}),
        ("encapsulationKeyCheck", {"ek": "00"}, {"testPassed": True}),
        ("decapsulationKeyCheck", {"dk": "00"}, {"testPassed": True}),
    )
    prompt_groups = []
    expected_groups = []
    case_id = 20
    for parameter_set in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        for function, test_values, expected_values in operations:
            prompt_groups.append({
                "tgId": case_id,
                "parameterSet": parameter_set,
                "function": function,
                "tests": [{"tcId": case_id, **test_values}],
            })
            expected_groups.append({
                "tgId": case_id,
                "tests": [{"tcId": case_id, **expected_values}],
            })
            case_id += 1
    files.update(_write_pair(root, FAMILIES[1], {"testGroups": prompt_groups},
                             {"testGroups": expected_groups}))
    files.update(_write_pair(root, FAMILIES[2], {
        "testGroups": [{"tgId": 12, "parameterSet": "ML-DSA-44", "keyFormat": "seed",
                        "tests": [{"tcId": 12, "seed": "00"}]}],
    }, {
        "testGroups": [{"tgId": 12, "tests": [{"tcId": 12, "pk": "7075626c6963",
                                               "sk": "736563726574"}]}],
    }))
    files.update(_write_pair(root, FAMILIES[3], {
        "testGroups": [{"tgId": 2, "parameterSet": "ML-DSA-44", "deterministic": True,
                        "signatureInterface": "internal",
                        "tests": [{"tcId": 2, "sk": "00", "message": "00"}]}],
    }, {
        "testGroups": [{"tgId": 2, "tests": [{"tcId": 2, "signature": "7369676e6174757265"}]}],
    }))
    files.update(_write_pair(root, FAMILIES[4], {
        "testGroups": [{"tgId": 3, "parameterSet": "ML-DSA-44",
                        "signatureInterface": "internal",
                        "tests": [{"tcId": 3, "pk": "00", "message": "00",
                                   "signature": "00"}]}],
    }, {
        "testGroups": [{"tgId": 3, "tests": [{"tcId": 3, "testPassed": True}]}],
    }))
    manifest_path.write_text(json.dumps({"files": files}, indent=2) + "\n", encoding="utf-8")


def _write_python_wrapper(path: Path, executable: str) -> None:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "if args[:2] == ['-m', 'unittest']:\n"
        "    print('Skipped unrelated unittest discovery for scoped integration')\n"
        "    raise SystemExit(0)\n"
        f"os.execv({executable!r}, [{executable!r}, *args])\n",
        encoding="utf-8",
    )
    path.chmod(0o700)


class TestPythonWrapper(unittest.TestCase):
    def test_interpreter_path_with_spaces(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            executable = root / "python with spaces"
            executable.symlink_to(sys.executable)
            wrapper = root / "wrapper"
            _write_python_wrapper(wrapper, str(executable))
            result = subprocess.run(
                [str(wrapper), "-c", "print('forwarded')"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(result.stdout.strip(), "forwarded")


@unittest.skipUnless(shutil.which("zsh"), "zsh is required to exercise the finalizer")
@unittest.skipUnless(PYTEST_AVAILABLE, "pytest is required for the real replay integration")
class TestRealPytestFinalizerIntegration(unittest.TestCase):
    def test_recursion_guard_is_independent_of_output_override(self):
        test = self.test_runner_replays_all_synthetic_pinned_families_with_real_pytest
        with patch.dict(os.environ, {"PQC_FINALIZER_TEST_PHASE": "1"}, clear=True):
            with self.assertRaises(unittest.SkipTest):
                test()
        with patch.dict(os.environ, {"PQC_OUT_DIR": "/tmp/unrelated"}, clear=True):
            with patch.object(tempfile, "TemporaryDirectory", side_effect=RuntimeError("continue")):
                with self.assertRaisesRegex(RuntimeError, "continue"):
                    test()

    def test_runner_replays_all_synthetic_pinned_families_with_real_pytest(self):
        if os.environ.get("PQC_FINALIZER_TEST_PHASE") == "1":
            self.skipTest("finalizer unit-test phase must not launch another finalizer")

        with tempfile.TemporaryDirectory(prefix="pqc-finalizer-integration-") as temp:
            work = Path(temp).resolve()
            output = work / "evidence"
            vectors = work / "vectors"
            vectors.mkdir()
            pins = work / "pins.json"
            _write_corpus(vectors, pins)

            module_dir = work / "adapter"
            module_dir.mkdir()
            adapter_source = module_dir / "synthetic_adapter.py"
            adapter_source.write_text(
                "class SyntheticAdapter:\n"
                "    def ml_kem_keygen_internal(self, param_set, d, z): return b'ek', b'dk'\n"
                "    def ml_kem_encaps_internal(self, param_set, ek, m): return b'ct', b'ss'\n"
                "    def ml_kem_decaps_internal(self, param_set, dk, c): return b'ss'\n"
                "    def ml_kem_encap_key_check(self, param_set, ek): return True\n"
                "    def ml_kem_decap_key_check(self, param_set, dk): return True\n"
                "    def ml_dsa_keygen_internal(self, param_set, seed): return b'public', b'secret'\n"
                "    def ml_dsa_sign_internal(self, param_set, sk, message, rnd, deterministic): "
                "return b'signature'\n"
                "    def ml_dsa_verify_internal(self, param_set, pk, message, signature): return True\n"
                "\n"
                "def create_pqc_adapter(): return SyntheticAdapter()\n",
                encoding="utf-8",
            )

            # Keep the ACVP pytest invocation real, while avoiding unrelated unit
            # suite discovery (which includes runner tests and is outside this scope).
            python = work / "python"
            _write_python_wrapper(python, sys.executable)

            cloudtrail = work / "cloudtrail.json"
            cloudtrail.write_text(json.dumps({"Records": [{
                "eventSource": "s3.amazonaws.com",
                "eventTime": "2026-12-25T12:00:00Z",
                "tlsDetails": {"keyExchange": "X25519MLKEM768"},
            }]}), encoding="utf-8")
            env = os.environ.copy()
            env.update({
                "PQC_PYTHON": str(python),
                "PYTHONPATH": str(module_dir),
                "PQC_OUT_DIR": str(output),
                "PQC_RUN_ID": "synthetic-pytest-integration",
                "PQC_CBOM_PATH": str(ROOT / "compliance/pqc_cbom_v1.json"),
                "PQC_EVIDENCE_ROOT": str(ROOT),
                "PQC_ACVP_TEST_TARGET": str(REPLAY),
                "PQC_PRODUCTION_ADAPTER_MODULE": "synthetic_adapter",
                "PQC_PRODUCTION_ADAPTER_FACTORY": "create_pqc_adapter",
                "ACVP_ROOT": str(vectors),
                "ACVP_PIN_MANIFEST": str(pins),
                "PQC_CLOUDTRAIL_JSON": str(cloudtrail),
                "PQC_CLOUDTRAIL_START": "2026-12-25T00:00:00Z",
                "PQC_CLOUDTRAIL_END": "2026-12-26T00:00:00Z",
                "DRY_RUN": "1",
                "PQC_ARCHIVE": "0",
                "RUN_LIVE_TLS": "0",
            })
            result = subprocess.run(
                ["zsh", str(RUNNER)],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                check=False,
                timeout=120,
            )

            status_path = output / "pqc_finalization_status.json"
            self.assertTrue(status_path.is_file(), result.stdout + result.stderr)
            status = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(status["checks"]["ACVP_REAL"]["status"], "PASS",
                             result.stdout + result.stderr +
                             (output / "acvp_tests.log").read_text(encoding="utf-8"))
            self.assertTrue(json.loads(
                (output / "acvp_evidence_validation.json").read_text(encoding="utf-8")
            )["passed"])
            adapter_report = json.loads(
                (output / "acvp_adapter_report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(adapter_report["module"], "synthetic_adapter")
            self.assertEqual(adapter_report["factory"], "create_pqc_adapter")
            self.assertEqual(adapter_report["source_file"], adapter_source.name)
            self.assertEqual(
                adapter_report["source_sha256"],
                hashlib.sha256(adapter_source.read_bytes()).hexdigest(),
            )
            self.assertIn("5 passed", (output / "acvp_tests.log").read_text(encoding="utf-8"))
            cases = ET.parse(output / "junit-acvp.xml").findall(".//testcase")
            self.assertEqual({case.attrib.get("name") for case in cases}, EXPECTED_TESTS)
            self.assertEqual(len(cases), len(EXPECTED_TESTS))
            self.assertEqual(
                (output / "test_pqc_acvp_replay.py").read_bytes(), REPLAY.read_bytes()
            )


if __name__ == "__main__":
    unittest.main()
