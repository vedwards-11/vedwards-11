import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gate_pqc_cbom import validate_cbom
from snapshot_pqc_cbom import snapshot

SOURCE = Path(__file__).with_name("pqc_cbom_v1.json")


class CbomSubjectRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "cbom.json"
        self.data = json.loads(SOURCE.read_text(encoding="utf-8"))

    def write_cbom(self):
        self.path.write_text(json.dumps(self.data), encoding="utf-8")

    def test_snapshot_includes_subject_subtree_without_top_level_components(self):
        evidence = self.root / "subject-evidence.json"
        evidence.write_text('{"observed":true}', encoding="utf-8")
        digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
        self.data.pop("components")
        self.data["metadata"]["component"] = {
            "type": "cryptographic-asset",
            "name": "subject asset",
            "properties": [
                {"name": "pqc:evidence-file", "value": evidence.name},
                {"name": "pqc:evidence-sha256", "value": digest},
            ],
        }
        self.write_cbom()

        output = self.root / "snapshot"
        report = snapshot(self.path, self.root, output)
        rewritten = json.loads((output / "pqc_cbom.json").read_text())
        evidence_name = rewritten["metadata"]["component"]["properties"][0]["value"]

        self.assertEqual(len(report["evidence_files"]), 1)
        self.assertEqual(evidence_name, report["evidence_files"][0]["file"])
        self.assertTrue((output / evidence_name).is_file())

    def test_gate_checks_crypto_assets_nested_under_subject(self):
        subject_asset = {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/subject/unapproved",
            "name": "unapproved subject child",
            "properties": [{"name": "pqc:algorithm", "value": "RSA-2048"}],
        }
        self.data["metadata"]["component"]["components"] = [subject_asset]
        self.write_cbom()

        result = validate_cbom(self.path)

        self.assertEqual(result["asset_count"], 4)
        self.assertFalse(result["passed"])
        self.assertTrue(any("RSA-2048" in finding for finding in result["findings"]))

    def test_gate_requires_algorithm_specific_quantum_security_level(self):
        self.data["components"][0]["cryptoProperties"]["algorithmProperties"][
            "nistQuantumSecurityLevel"
        ] = 5
        self.write_cbom()

        result = validate_cbom(self.path)

        self.assertFalse(result["passed"])
        self.assertTrue(any("must be 3" in finding for finding in result["findings"]))

    def test_policy_only_validation_never_asserts_production_evidence(self):
        self.data["metadata"]["properties"][0]["value"] = "production-observed"
        for asset in self.data["components"]:
            props = {item["name"]: item for item in asset["properties"]}
            props["pqc:evidence-class"]["value"] = "production-observed"
            asset["properties"].extend([
                {"name": "pqc:evidence-file", "value": "not-checked.log"},
                {"name": "pqc:evidence-sha256", "value": "0" * 64},
            ])
        self.write_cbom()

        result = validate_cbom(self.path, production=False)

        self.assertTrue(result["passed"])
        self.assertFalse(result["production_evidence"])

    def test_production_evidence_hashing_does_not_read_whole_files(self):
        self.data["metadata"]["properties"][0]["value"] = "production-observed"
        evidence_paths = []
        for index, asset in enumerate(self.data["components"]):
            evidence = self.root / f"evidence-{index}.json"
            evidence.write_bytes(b"observed evidence\n" * 65536)
            evidence_paths.append(evidence)
            digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
            props = {item["name"]: item for item in asset["properties"]}
            props["pqc:evidence-class"]["value"] = "production-observed"
            asset["properties"].extend([
                {"name": "pqc:evidence-file", "value": evidence.name},
                {"name": "pqc:evidence-sha256", "value": digest},
            ])
        self.write_cbom()

        original_read_bytes = Path.read_bytes

        def reject_evidence_read(path):
            if path in evidence_paths:
                raise AssertionError("evidence hashing must stream")
            return original_read_bytes(path)

        with patch.object(Path, "read_bytes", new=reject_evidence_read):
            result = validate_cbom(self.path, production=True, evidence_root=self.root)

        self.assertTrue(result["passed"], result["findings"])
        self.assertTrue(result["production_evidence"])


if __name__ == "__main__":
    unittest.main()
