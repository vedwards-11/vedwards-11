import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from gate_pqc_cbom import REQUIRED_DEFAULT, validate_cbom
from snapshot_pqc_cbom import snapshot

SOURCE = Path(__file__).with_name("pqc_cbom_v1.json")


class CbomGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "cbom.json"
        self.data = json.loads(SOURCE.read_text())
        self.write()

    def write(self):
        self.path.write_text(json.dumps(self.data))

    def test_design_inventory_is_policy_pass_not_production_evidence(self):
        result = validate_cbom(self.path)
        self.assertTrue(result["passed"])
        self.assertFalse(result["production_evidence"])
        self.assertEqual(set(result["algorithms"]), set(REQUIRED_DEFAULT))

    def test_unapproved_classical_and_missing_assets_fail(self):
        asset = copy.deepcopy(self.data["components"][0])
        asset["bom-ref"] = "crypto/rsa"
        asset["name"] = "RSA"
        asset["properties"][0]["value"] = "RSA-2048"
        self.data["components"].append(asset)
        self.write()
        result = validate_cbom(self.path)
        self.assertFalse(result["passed"])
        self.assertTrue(any("unapproved" in detail for detail in result["findings"]))

        self.data["components"] = self.data["components"][1:]
        self.write()
        self.assertFalse(validate_cbom(self.path)["passed"])

    def test_missing_quantum_level_oid_and_bool_level_fail(self):
        for edit in (
            lambda asset: asset["cryptoProperties"]["algorithmProperties"].pop("nistQuantumSecurityLevel"),
            lambda asset: asset["cryptoProperties"].__setitem__("oid", "1.2.3"),
            lambda asset: asset["cryptoProperties"]["algorithmProperties"].__setitem__(
                "nistQuantumSecurityLevel", True),
        ):
            data = copy.deepcopy(self.data)
            edit(data["components"][0])
            self.data = data
            self.write()
            self.assertFalse(validate_cbom(self.path)["passed"])

    def test_unknown_asset_and_duplicate_properties_fail(self):
        data = copy.deepcopy(self.data)
        data["components"][0]["properties"].append(
            {"name": "pqc:algorithm", "value": "ML-KEM-768"})
        self.data = data
        self.write()
        self.assertFalse(validate_cbom(self.path)["passed"])

    def test_production_requires_evidence_digest_and_real_file(self):
        data = copy.deepcopy(self.data)
        for asset in data["components"]:
            props = {prop["name"]: prop for prop in asset["properties"]}
            props["pqc:evidence-class"]["value"] = "production-observed"
            props["pqc:evidence-sha256"] = {"name": "pqc:evidence-sha256", "value": "0" * 64}
            props["pqc:evidence-file"] = {"name": "pqc:evidence-file", "value": "missing.log"}
        self.data = data
        self.write()
        self.assertFalse(validate_cbom(self.path, production=True)["passed"])

    def test_production_evidence_is_digest_bound_to_observed_files(self):
        data = copy.deepcopy(self.data)
        data["metadata"]["properties"][0]["value"] = "production-observed"
        for index, asset in enumerate(data["components"]):
            evidence = self.path.parent / f"evidence-{index}.json"
            evidence.write_text(json.dumps({"asset": asset["name"], "test": "observed"}))
            props = {prop["name"]: prop for prop in asset["properties"]}
            props["pqc:evidence-class"]["value"] = "production-observed"
            asset["properties"].extend([
                {"name": "pqc:evidence-file", "value": evidence.name},
                {"name": "pqc:evidence-sha256",
                 "value": hashlib.sha256(evidence.read_bytes()).hexdigest()},
            ])
        self.data = data
        self.write()
        result = validate_cbom(self.path, production=True, evidence_root=self.path.parent)
        self.assertTrue(result["passed"], result["findings"])
        self.assertTrue(result["production_evidence"])

    def test_duplicate_json_keys_fail(self):
        self.path.write_text('{"bomFormat":"CycloneDX","bomFormat":"other"}')
        self.assertFalse(validate_cbom(self.path)["passed"])

    def test_snapshot_binds_and_bundles_production_evidence(self):
        data = copy.deepcopy(self.data)
        data["metadata"]["properties"][0]["value"] = "production-observed"
        for index, asset in enumerate(data["components"]):
            evidence = self.path.parent / f"source-evidence-{index}.json"
            evidence.write_text(json.dumps({"asset": asset["name"]}))
            props = {prop["name"]: prop for prop in asset["properties"]}
            props["pqc:evidence-class"]["value"] = "production-observed"
            asset["properties"].extend([
                {"name": "pqc:evidence-file", "value": evidence.name},
                {"name": "pqc:evidence-sha256",
                 "value": hashlib.sha256(evidence.read_bytes()).hexdigest()},
            ])
        self.path.write_text(json.dumps(data))
        out = self.path.parent / "snapshot"
        report = snapshot(self.path, self.path.parent, out)
        self.assertEqual(len(report["evidence_files"]), 3)
        self.assertEqual(len(list(out.glob("evidence_*.bin"))), 3)
        result = validate_cbom(out / "pqc_cbom.json", production=True, evidence_root=out)
        self.assertTrue(result["passed"], result["findings"])

    def test_snapshot_rejects_path_escape_and_wrong_digest(self):
        data = copy.deepcopy(self.data)
        asset = data["components"][0]
        asset["properties"].extend([
            {"name": "pqc:evidence-file", "value": "../outside"},
            {"name": "pqc:evidence-sha256", "value": "0" * 64},
        ])
        self.path.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            snapshot(self.path, self.path.parent, self.path.parent / "snapshot-escape")

        data["components"][0]["properties"][-2]["value"] = "source-evidence.json"
        (self.path.parent / "source-evidence.json").write_text("wrong content")
        self.path.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            snapshot(self.path, self.path.parent, self.path.parent / "snapshot-digest")


if __name__ == "__main__":
    unittest.main()
