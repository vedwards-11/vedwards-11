"""Offline regression tests; AWS calls are mocked and never sent."""
import argparse
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from archive_mcp_siem_bundle import archive
from build_mcp_pinned_schemas import build_pinned_schemas
from generate_synthetic_staging import chain, generate, make_event
from mcp_jcs_audit_validator import (
    MAX_LINE_BYTES, jcs_canonical_bytes, sha256_jcs, validate_mcp_ndjson,
)
from merge_oscal_mcp_controls import merge_controls
from run_dry_run import run


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.checkpoint = generate(self.root)
        self.manifest = self.root / "mcp_pinned_schemas.json"
        build_pinned_schemas(self.root / "synthetic_cyclonedx_sbom.json",
                            self.root / "mcp_pinned_schemas.csv", self.manifest)
        self.input = self.root / "case.ndjson"

    def validate(self, events, **kwargs):
        self.input.write_text("".join(json.dumps(e) + "\n" for e in events))
        return validate_mcp_ndjson(self.input, self.manifest, **kwargs)

    def codes(self, report):
        return {f["code"] for f in report["findings"]}

    def test_complete_dry_run(self):
        run(self.root)
        report = json.loads((self.root / "mcp_jcs_validation_report.json").read_text())
        self.assertTrue(report["passed"])
        self.assertTrue(report["checkpoint_verified"])

    def test_jcs_numeric_and_utf16_vectors(self):
        self.assertEqual(jcs_canonical_bytes({"z": 1.0, "a": -0.0}), b'{"a":0,"z":1}')
        self.assertEqual(jcs_canonical_bytes([1e-7, 1e-6, 1e20, 1e21]),
                         b'[1e-7,0.000001,100000000000000000000,1e+21]')
        self.assertEqual(jcs_canonical_bytes({"\ue000": 1, "\U0001f600": 2}),
                         '{"😀":2,"":1}'.encode())

    def test_exfiltration_exact_boundaries(self):
        for delta, detected in ((0, True), (59.999, True), (60, True), (60.001, False)):
            with self.subTest(delta=delta):
                report = self.validate(chain([
                    make_event(1, 0, taint="web_fetch", tool="web_fetch"),
                    make_event(2, delta, tool="http_post")]))
                self.assertEqual("SIG-SIEM-EXFIL-CHAIN" in self.codes(report), detected)

    def test_exfiltration_identity_isolation(self):
        for field in ("session_id", "client_id", "sub"):
            with self.subTest(field=field):
                outbound = make_event(2, 20, tool="http_post")
                outbound["caller"][field] = "different"
                report = self.validate(chain([
                    make_event(1, 0, taint="external_email_body"), outbound]))
                self.assertTrue(report["passed"])

    def test_outbound_before_read_and_single_tainted_write(self):
        report = self.validate(chain([make_event(1, 0, tool="http_post"),
                                      make_event(2, 20, taint="web_fetch", tool="http_post")]))
        self.assertTrue(report["passed"])
        report = self.validate(chain([make_event(1, 0, taint="web_fetch", tool="http_post")]))
        self.assertTrue(report["passed"])
        report = self.validate(chain([make_event(1, 0, taint="web_fetch", tool="http_post"),
                                      make_event(2, 20, tool="http_post")]))
        self.assertTrue(report["passed"])

    def test_repeated_taint_refreshes_window(self):
        report = self.validate(chain([make_event(1, 0, taint="web_fetch"),
                                     make_event(2, 50, taint="web_fetch"),
                                     make_event(3, 100, tool="tools/http_post")]))
        self.assertIn("SIG-SIEM-EXFIL-CHAIN", self.codes(report))

    def test_expiry_uses_monotonic_watermark_and_handles_max_timestamp(self):
        # An out-of-order record must not move the expiry watermark backward.
        report = self.validate(chain([
            make_event(1, 100),
            make_event(2, 0, taint="web_fetch"),
            make_event(3, 50, tool="http_post"),
        ]))
        self.assertNotIn("SIG-SIEM-EXFIL-CHAIN", self.codes(report))

        extreme_read = make_event(1, 0, taint="web_fetch")
        extreme_outbound = make_event(2, 20, tool="http_post")
        for event in (extreme_read, extreme_outbound):
            timestamp = "9999-12-31T23:59:59Z"
            event["timestamp_utc"] = timestamp
            event["approval"]["timestamp_utc"] = timestamp
        report = self.validate(chain([extreme_read, extreme_outbound]))
        self.assertIn("SIG-SIEM-EXFIL-CHAIN", self.codes(report))

    def test_digest_drift_and_unapproved(self):
        for field, value, code in (
            ("schema_hash_sha256", "0" * 64, "MCP-DRIFT"),
            ("package_digest_sha256", "0" * 64, "PACKAGE-DRIFT"),
            ("server_id", "unapproved", "MCP-UNAPPROVED"),
        ):
            with self.subTest(field=field):
                event = make_event(1, 0)
                event["mcp_server"][field] = value
                self.assertIn("SIG-SIEM-" + code, self.codes(self.validate(chain([event]))))

    def test_auth_and_approval_fail_closed(self):
        for section, field, value, code in (
            ("caller", "token_aud_verified", False, "AUTH-BYPASS"),
            ("caller", "token_aud_verified", "false", "SCHEMA-INVALID"),
            ("approval", "hitl_required", "false", "SCHEMA-INVALID"),
            ("approval", "decision", "DENIED", "HITL-BYPASS"),
            ("approval", "approver_sub", "", "HITL-BYPASS"),
            ("approval", "timestamp_utc", "2030-01-01T00:00:00Z", "HITL-BYPASS"),
            ("approval", "justification_hash", None, "HITL-BYPASS"),
        ):
            with self.subTest(field=field):
                event = make_event(1, 0)
                event[section][field] = value
                self.assertIn("SIG-SIEM-" + code, self.codes(self.validate(chain([event]))))

    def test_malformed_schema_is_reported_not_crashed(self):
        for value in (None, [], 1, "text", {}, {"caller": None}):
            with self.subTest(value=value):
                self.assertIn("SIG-SIEM-SCHEMA-INVALID", self.codes(self.validate([value])))
        for field in ("caller", "mcp_server", "provenance", "approval", "request", "response"):
            event = make_event(1, 0)
            event[field] = []
            with self.subTest(field=field):
                self.assertFalse(self.validate([event])["passed"])

    def test_strict_json(self):
        for text in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{broken',
                     '{"a":9007199254740992}', '{"a":"\\ud800"}'):
            with self.subTest(text=text):
                self.input.write_text(text + "\n")
                report = validate_mcp_ndjson(self.input, self.manifest)
                self.assertIn("SIG-SIEM-MALFORMED-JSON", self.codes(report))
                self.assertEqual(report["unparsed_pct"], 100)

    def test_invalid_utf8_and_record_limit(self):
        for data, code in ((b"\xff\n", "MALFORMED-JSON"),
                           (b"x" * (MAX_LINE_BYTES + 10) + b"\n", "RECORD-TOO-LARGE")):
            self.input.write_bytes(data)
            report = validate_mcp_ndjson(self.input, self.manifest)
            self.assertIn("SIG-SIEM-" + code, self.codes(report))
            self.assertEqual(report["total_events"], 1)

    def test_empty_and_invalid_manifests_fail(self):
        self.input.write_text("\n")
        self.assertIn("SIG-SIEM-EMPTY-STREAM", self.codes(
            validate_mcp_ndjson(self.input, self.manifest)))
        baseline = json.loads(self.manifest.read_text())
        for data in ([], {}, [baseline[0], baseline[0]], [{"server_id": "no-digests"}]):
            self.manifest.write_text(json.dumps(data))
            self.assertIn("SIG-SIEM-MANIFEST-INVALID",
                          self.codes(self.validate(chain([make_event(1, 0)]))))
        self.assertIn("SIG-SIEM-MANIFEST-INVALID", self.codes(
            validate_mcp_ndjson(self.input, None)))

    def test_secret_redaction_including_json_escapes(self):
        token = "Bearer " + "synthetic-test-token-only"
        event = make_event(1, 0)
        event["request"]["note"] = token
        events = chain([event])
        report = self.validate(events)
        self.assertIn("SIG-SIEM-SECRET-LEAK", self.codes(report))
        self.assertNotIn(token, json.dumps(report))
        self.input.write_text(json.dumps(events[0]).replace("Bearer", "\\u0042earer") + "\n")
        self.assertIn("SIG-SIEM-SECRET-LEAK", self.codes(
            validate_mcp_ndjson(self.input, self.manifest)))
        escaped_key_event = make_event(1, 0)
        escaped_key_event["request"]["password"] = "synthetic-secret-value"
        escaped_key_event = chain([escaped_key_event])[0]
        self.input.write_text(
            json.dumps(escaped_key_event).replace('"password"', '"\\u0070assword"') + "\n"
        )
        report = validate_mcp_ndjson(self.input, self.manifest)
        self.assertIn("SIG-SIEM-SECRET-LEAK", self.codes(report))

    def test_malformed_json_still_reports_raw_secret_leaks(self):
        self.input.write_bytes(
            b'{"password":"synthetic-secret-value","broken":\xff\n'
        )
        report = validate_mcp_ndjson(self.input, self.manifest)
        self.assertIn("SIG-SIEM-MALFORMED-JSON", self.codes(report))
        self.assertIn("SIG-SIEM-SECRET-LEAK", self.codes(report))

    def test_chain_replay_and_time_order(self):
        events = chain([make_event(1, 0), make_event(2, 20)])
        events[1]["provenance"]["prev_event_hash"] = "f" * 64
        self.assertIn("SIG-SIEM-CHAIN-BROKEN", self.codes(self.validate(events)))
        events = chain([make_event(1, 20), make_event(1, 0)])
        self.assertEqual(self.codes(self.validate(events)),
                         {"SIG-SIEM-REPLAY", "SIG-SIEM-TIME-ORDER"})

    def test_independent_checkpoint_detects_truncation_and_rewrite(self):
        events = chain([make_event(1, 0), make_event(2, 20)])
        expected = sha256_jcs(events[-1])
        for modified in (events[:1], chain([make_event(1, 1), make_event(2, 21)])):
            report = self.validate(modified, expected_final_hash=expected, expected_event_count=2)
            self.assertIn("SIG-SIEM-FINAL-HASH", self.codes(report))
            self.assertFalse(report["checkpoint_verified"])

    def test_schema_invalid_record_still_advances_chain(self):
        events = chain([make_event(1, 0), make_event(2, 20), make_event(3, 30)])
        events[1]["schema_version"] = "unsupported"
        events = chain(events)
        report = self.validate(events)
        self.assertEqual(self.codes(report), {"SIG-SIEM-SCHEMA-INVALID"})
        self.assertEqual(report["final_chain_hash"], sha256_jcs(events[-1]))

    def archive_args(self):
        return argparse.Namespace(
            input=self.root / "mcp_staging_audit.ndjson", manifest=self.manifest,
            expected_final_hash=self.checkpoint["expected_final_hash"],
            expected_event_count=self.checkpoint["expected_event_count"],
            receipt=self.root / "receipt.json", execute=False,
            accept_irreversible_compliance=None, region=None, account=None,
            bucket=None, prefix=None, retention_until=None)

    def test_archive_dry_run_never_calls_aws(self):
        with patch("archive_mcp_siem_bundle.aws_json") as aws:
            archive(self.archive_args())
            aws.assert_not_called()

    def test_archive_rejects_failed_validation(self):
        args = self.archive_args()
        args.expected_final_hash = "f" * 64
        with patch("archive_mcp_siem_bundle.aws_json") as aws:
            with self.assertRaises(ValueError):
                archive(args)
            aws.assert_not_called()

    def test_archive_rejects_synthetic_before_aws(self):
        args = self.archive_args()
        args.execute = True
        args.accept_irreversible_compliance = "I_ACCEPT_IRREVERSIBLE_COMPLIANCE"
        args.region, args.account, args.bucket, args.prefix = "us-gov-west-1", "000000000000", "test", "test"
        args.retention_until = "2099-01-01T00:00:00Z"
        with patch("archive_mcp_siem_bundle.aws_json") as aws:
            with self.assertRaises(ValueError):
                archive(args)
            aws.assert_not_called()

    def real_archive_args(self):
        args = self.archive_args()
        events = [make_event(1, 0), make_event(2, 20)]
        for index, event in enumerate(events):
            event["event_id"] = f"archive-mock-{index}"
        events = chain(events)
        args.input.write_text("".join(json.dumps(e) + "\n" for e in events))
        args.expected_final_hash = sha256_jcs(events[-1])
        args.expected_event_count = 2
        args.execute = True
        args.accept_irreversible_compliance = "I_ACCEPT_IRREVERSIBLE_COMPLIANCE"
        args.region, args.account, args.bucket, args.prefix = "us-gov-west-1", "000000000000", "test", "test"
        args.retention_until = "2099-01-01T00:00:00Z"
        return args

    def mock_archive_aws(self, args, *, mismatch=False, wrong_account=False, no_lock=False):
        def respond(region, *command):
            self.assertEqual(region, args.region)
            if command[:2] == ("sts", "get-caller-identity"):
                return {"Account": "wrong" if wrong_account else args.account,
                        "Arn": "arn:aws-us-gov:iam::000000000000:role/test"}
            self.assertIn("--expected-bucket-owner", command)
            if command[1] == "get-object-lock-configuration":
                return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Disabled" if no_lock else "Enabled"}}
            if command[1] == "get-bucket-versioning":
                return {"Status": "Enabled"}
            if command[1] == "put-object":
                self.assertIn("--if-none-match", command)
                body = Path(command[command.index("--body") + 1])
                respond.size = body.stat().st_size
                respond.checksum = command[command.index("--checksum-sha256") + 1]
                return {"VersionId": "mock-version"}
            if command[1] == "head-object":
                self.assertIn("--version-id", command)
                return {"ChecksumSHA256": "wrong" if mismatch else respond.checksum,
                        "ObjectLockMode": "COMPLIANCE",
                        "ObjectLockRetainUntilDate": args.retention_until,
                        "ContentLength": respond.size}
            self.fail("Unexpected AWS operation")
        return respond

    def test_archive_success_verifies_every_version_and_receipt(self):
        args = self.real_archive_args()
        args.input.write_text("\n" + args.input.read_text() + "\n")
        with patch("archive_mcp_siem_bundle.aws_json", side_effect=self.mock_archive_aws(args)):
            archive(args)
        receipt = json.loads(args.receipt.read_text())
        self.assertTrue(receipt["complete"])
        self.assertEqual(len(receipt["objects"]), 4)
        self.assertTrue(all(item["verified"] for item in receipt["objects"]))

    def test_validator_cli_exit_codes_and_report(self):
        script = Path(__file__).with_name("mcp_jcs_audit_validator.py")
        for name, expected in (("mcp_staging_audit.ndjson", 0),
                               ("mcp_exfiltration_attack.ndjson", 1),
                               ("nonexistent.ndjson", 2)):
            with self.subTest(name=name):
                result = subprocess.run([
                    sys.executable, str(script), "--input", str(self.root / name),
                    "--manifest", str(self.manifest), "--output", str(self.root / "cli.json"),
                ], capture_output=True, text=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected < 2:
                    report = json.loads((self.root / "cli.json").read_text())
                    self.assertEqual(report["passed"], expected == 0)

    def test_archive_verification_failure_preserves_partial_receipt(self):
        args = self.real_archive_args()
        with patch("archive_mcp_siem_bundle.aws_json",
                   side_effect=self.mock_archive_aws(args, mismatch=True)):
            with self.assertRaises(ValueError):
                archive(args)
        receipt = json.loads(args.receipt.read_text())
        self.assertFalse(receipt["complete"])
        self.assertEqual(len(receipt["objects"]), 1)
        self.assertFalse(receipt["objects"][0]["verified"])

    def test_archive_wrong_identity_or_bucket_lock_never_uploads(self):
        for options in ({"wrong_account": True}, {"no_lock": True}):
            args = self.real_archive_args()
            with self.subTest(options=options), patch(
                "archive_mcp_siem_bundle.aws_json",
                side_effect=self.mock_archive_aws(args, **options)
            ) as aws:
                with self.assertRaises(ValueError):
                    archive(args)
                self.assertFalse(any(call.args[2] == "put-object" for call in aws.call_args_list))
            self.assertFalse(args.receipt.exists())

    def test_sbom_does_not_allowlist_dependencies(self):
        sbom = self.root / "synthetic_cyclonedx_sbom.json"
        data = json.loads(sbom.read_text())
        data["components"].append({"name": "ordinary-dependency"})
        sbom.write_text(json.dumps(data))
        rows = build_pinned_schemas(sbom, self.root / "pins.csv", self.root / "pins.json")
        self.assertEqual(len(rows), 1)
        data["components"] = [{"name": "ordinary-dependency"}]
        sbom.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            build_pinned_schemas(sbom, self.root / "pins.csv", self.root / "pins.json")

    def test_oscal_rejects_ssp_and_merges_idempotently(self):
        source, output = self.root / "oscal.json", self.root / "merged.json"
        source.write_text(json.dumps({"system-security-plan": {}}))
        with self.assertRaises(ValueError):
            merge_controls(source, output, "catalog.json")
        source.write_text(json.dumps({"component-definition": {
            "uuid": "00000000-0000-4000-8000-000000000001",
            "metadata": {"title": "Synthetic", "version": "1", "oscal-version": "1.1.3",
                         "last-modified": "2026-12-24T00:00:00Z"}}}))
        merge_controls(source, output, "catalog.json")
        merge_controls(output, output, "catalog.json")
        components = json.loads(output.read_text())["component-definition"]["components"]
        self.assertEqual(len(components), 1)
        self.assertEqual(len(components[0]["control-implementations"][0]["implemented-requirements"]), 14)


if __name__ == "__main__":
    unittest.main()
