import json
import tempfile
import unittest
from pathlib import Path

from build_mcp_pinned_schemas import build_pinned_schemas
from merge_oscal_mcp_controls import merge_controls


PACKAGE_HASH = "1" * 64
SCHEMA_HASH = "2" * 64


class TargetedReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def component(self, server_id):
        return {
            "type": "application",
            "name": server_id,
            "version": "1",
            "hashes": [{"alg": "SHA-256", "content": PACKAGE_HASH}],
            "properties": [
                {"name": "mcp.server_id", "value": server_id},
                {"name": "mcp.schema_hash_sha256", "value": SCHEMA_HASH},
            ],
        }

    def test_siem_rule_selects_all_critical_findings(self):
        rule = Path(__file__).with_name("mcp_siem_rules_pack.yml").read_text()
        self.assertIn("detection:\n    selection:\n        severity: critical\n"
                      "    condition: selection\n", rule)

    def test_duplicate_unrelated_property_is_allowed(self):
        sbom = self.root / "sbom.json"
        component = self.component("nested-mcp")
        component["properties"].extend([
            {"name": "unrelated", "value": "one"},
            {"name": "unrelated", "value": "two"},
        ])
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [component],
        }))
        rows = build_pinned_schemas(
            sbom, self.root / "pins.csv", self.root / "pins.json")
        self.assertEqual([row["server_id"] for row in rows], ["nested-mcp"])

    def test_unrelated_property_without_value_is_allowed(self):
        sbom = self.root / "sbom.json"
        component = self.component("mcp")
        component["properties"].append({"name": "unrelated"})
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [component],
        }))
        rows = build_pinned_schemas(
            sbom, self.root / "pins.csv", self.root / "pins.json")
        self.assertEqual([row["server_id"] for row in rows], ["mcp"])

    def test_duplicate_mcp_property_is_rejected(self):
        sbom = self.root / "sbom.json"
        component = self.component("mcp")
        component["properties"].append(
            {"name": "mcp.server_id", "value": "mcp"})
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [component],
        }))
        with self.assertRaises(ValueError):
            build_pinned_schemas(
                sbom, self.root / "pins.csv", self.root / "pins.json")

    def test_subject_and_nested_components_are_traversed(self):
        sbom = self.root / "sbom.json"
        nested = self.component("nested-mcp")
        subject = self.component("subject-mcp")
        subject["components"] = [nested]
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": subject},
            "components": [],
        }))
        rows = build_pinned_schemas(
            sbom, self.root / "pins.csv", self.root / "pins.json")
        self.assertEqual(
            [row["server_id"] for row in rows],
            ["nested-mcp", "subject-mcp"],
        )

        subject["components"][0] = self.component("subject-mcp")
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": subject},
        }))
        with self.assertRaises(ValueError):
            build_pinned_schemas(sbom, self.root / "pins.csv", self.root / "pins.json")

    def test_oscal_schema_directive_is_allowed_but_ssp_is_not(self):
        source = self.root / "source.json"
        output = self.root / "output.json"
        source.write_text(json.dumps({
            "$schema": "https://example.test/oscal/component-definition-schema.json",
            "component-definition": {
                "metadata": {"title": "Synthetic", "last-modified": "2026-12-24T00:00:00Z"},
                "components": [],
            },
        }))
        merge_controls(source, output, "catalog.json")
        self.assertIn("$schema", json.loads(output.read_text()))

        source.write_text(json.dumps({"system-security-plan": {}}))
        with self.assertRaises(ValueError):
            merge_controls(source, output, "catalog.json")

    def test_malformed_component_structures_fail_closed(self):
        cases = (
            {"bomFormat": "CycloneDX", "components": [None]},
            {"bomFormat": "CycloneDX", "components": [{
                "properties": "not-an-array",
            }]},
            {"bomFormat": "CycloneDX", "components": [{
                "properties": [None],
            }]},
            {"bomFormat": "CycloneDX", "components": [{
                "components": "not-an-array",
            }]},
        )
        for index, data in enumerate(cases):
            with self.subTest(index=index):
                sbom = self.root / f"malformed-{index}.json"
                sbom.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    build_pinned_schemas(
                        sbom, self.root / "pins.csv", self.root / "pins.json")

    def test_mcp_property_missing_value_fails_closed(self):
        sbom = self.root / "sbom.json"
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [{
                "properties": [{"name": "mcp.server_id"}],
            }],
        }))
        with self.assertRaises(ValueError):
            build_pinned_schemas(
                sbom, self.root / "pins.csv", self.root / "pins.json")

    def test_deeply_nested_components_are_supported_iteratively(self):
        component = self.component("deep-mcp")
        for _ in range(100):
            component = {"components": [component]}
        sbom = self.root / "deep.json"
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [component],
        }))
        rows = build_pinned_schemas(
            sbom, self.root / "pins.csv", self.root / "pins.json")
        self.assertEqual([row["server_id"] for row in rows], ["deep-mcp"])


if __name__ == "__main__":
    unittest.main()
