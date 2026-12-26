import base64
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from archive_pqc_run import ACK, archive, aws_json
from audit_pqc_cloudtrail import audit
from validate_acvp_evidence import EXPECTED_FOLDERS, EXPECTED_TESTS, validate as validate_acvp
from write_pqc_run_status import REQUIRED


class EvidenceToolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_cloudtrail_real_field_missing_coverage_and_time_window(self):
        start = datetime(2026, 12, 24, tzinfo=timezone.utc)
        end = datetime(2026, 12, 25, tzinfo=timezone.utc)
        path = self.root / "cloudtrail.json"
        path.write_text(json.dumps({"Records": [
            {"eventSource": "s3.amazonaws.com", "eventTime": "2026-12-24T12:00:00Z",
             "tlsDetails": {"keyExchange": "X25519MLKEM768"}},
            {"eventSource": "s3.amazonaws.com", "eventTime": "2026-12-24T13:00:00Z",
             "tlsDetails": {"keyExchange": "x25519"}},
            {"eventSource": "kms.amazonaws.com", "eventTime": "2026-12-24T12:00:00Z",
             "tlsDetails": {"keyExchange": "X25519MLKEM768"}},
        ]}))
        result = audit(path, "s3.amazonaws.com", start, end)
        self.assertFalse(result["passed"])
        self.assertEqual(result["hybrid_or_pq_key_exchange_count"], 1)
        self.assertEqual(result["classical_key_exchange_count"], 1)
        self.assertEqual(result["out_of_scope_event_count"], 1)

        path.write_text(json.dumps({"Events": [{
            "CloudTrailEvent": json.dumps({
                "eventSource": "s3.amazonaws.com", "eventTime": "2026-12-26T00:00:00Z",
                "tlsDetails": {"keyExchange": "X25519MLKEM768"}})
        }]}))
        result = audit(path, "s3.amazonaws.com", start, end)
        self.assertFalse(result["passed"])
        self.assertEqual(result["outside_requested_window_count"], 1)

        path.write_text(json.dumps({"Events": [{"CloudTrailEvent": "{broken"}]}))
        result = audit(path, "s3.amazonaws.com", start, end)
        self.assertFalse(result["passed"])
        self.assertEqual(result["malformed_event_count"], 1)

    def _run_directory(self, *, finalizable=True):
        directory = self.root / f"run-{len(list(self.root.glob('run-*')))}"
        directory.mkdir()
        status = {
            "finalizable": finalizable,
            "required_gates": list(REQUIRED),
            "checks": {gate: {"status": "PASS"} for gate in REQUIRED},
        }
        (directory / "pqc_finalization_status.json").write_text(json.dumps(status))
        (directory / "test.log").write_text("synthetic test evidence only\n")
        digest = hashlib.sha256((directory / "pqc_finalization_status.json").read_bytes()).hexdigest()
        digest2 = hashlib.sha256((directory / "test.log").read_bytes()).hexdigest()
        (directory / "pqc_verification_suite.sha256").write_text(
            f"{digest}  pqc_finalization_status.json\n{digest2}  test.log\n")
        return directory

    def _args(self, directory):
        import argparse
        return argparse.Namespace(
            run_dir=directory, run_id="pqc-run-test", profile="test-profile",
            region="us-gov-west-1", account="123456789012", bucket="pqc-test-bucket",
            prefix="evidence/pqc", retain_until="2099-01-01T00:00:00Z",
            receipt=self.root / "receipt.json", acknowledgement=ACK)

    def _aws_responder(self, args, *, wrong_account=False, no_encryption=False,
                       legal_hold=None):
        def responder(profile, region, *operation):
            self.assertEqual(profile, args.profile)
            self.assertEqual(region, args.region)
            command = operation[0:2]
            if command == ("sts", "get-caller-identity"):
                return {"Account": "000000000000" if wrong_account else args.account,
                        "Arn": "arn:aws-us-gov:iam::123456789012:role/test"}
            if command == ("s3api", "get-object-lock-configuration"):
                return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}
            if command == ("s3api", "get-bucket-versioning"):
                return {"Status": "Enabled"}
            if command == ("s3api", "get-bucket-location"):
                return {"LocationConstraint": args.region}
            if command == ("s3api", "get-bucket-encryption"):
                if no_encryption:
                    return {"ServerSideEncryptionConfiguration": {"Rules": []}}
                return {"ServerSideEncryptionConfiguration": {"Rules": [
                    {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}
            if command == ("s3api", "put-object"):
                archive_path = Path(operation[operation.index("--body") + 1])
                responder.length = archive_path.stat().st_size
                responder.checksum = operation[operation.index("--checksum-sha256") + 1]
                with tarfile.open(archive_path, "r:gz") as tar:
                    self.assertIn("pqc_verification_suite.sha256", tar.getnames())
                return {"VersionId": "synthetic-version"}
            if command == ("s3api", "head-object"):
                return {"ChecksumSHA256": responder.checksum,
                        "ObjectLockMode": "COMPLIANCE",
                        "ServerSideEncryption": "AES256",
                        "ObjectLockRetainUntilDate": args.retain_until,
                        "ContentLength": responder.length}
            if command == ("s3api", "get-object-legal-hold"):
                return {"LegalHold": {"Status": "OFF"}} if legal_hold is None else legal_hold
            self.fail(f"Unexpected AWS operation: {operation}")
        return responder

    def test_archive_success_mocked_checks_version_checksum_and_lock(self):
        directory = self._run_directory()
        args = self._args(directory)
        with patch("archive_pqc_run.aws_json", side_effect=self._aws_responder(args)):
            archive(args)
        receipt = json.loads(args.receipt.read_text())
        self.assertTrue(receipt["complete"])
        self.assertEqual(receipt["objects"][0]["version_id"], "synthetic-version")
        self.assertTrue(receipt["objects"][0]["verified"])

    def test_archive_records_verified_legal_hold_status(self):
        for hold_status in ("ON", "OFF"):
            with self.subTest(hold_status=hold_status):
                args = self._args(self._run_directory())
                args.receipt = self.root / f"receipt-{hold_status}.json"
                responder = self._aws_responder(
                    args, legal_hold={"LegalHold": {"Status": hold_status}})
                with patch("archive_pqc_run.aws_json", side_effect=responder) as aws:
                    archive(args)
                receipt = json.loads(args.receipt.read_text())
                entry = receipt["objects"][0]
                self.assertIs(receipt["complete"], True)
                self.assertIs(entry["verified"], True)
                self.assertEqual(entry["legal_hold_status"], hold_status)
                self.assertEqual(entry["sha256_hex"],
                                 base64.b64decode(entry["sha256_base64"]).hex())
                self.assertEqual(entry["retention_mode"], "COMPLIANCE")
                self.assertEqual(entry["retain_until"], args.retain_until)
                aws.assert_any_call(
                    args.profile, args.region, "s3api", "get-object-legal-hold",
                    "--bucket", args.bucket, "--expected-bucket-owner", args.account,
                    "--key", entry["key"], "--version-id", "synthetic-version")

    def test_archive_rejects_unverified_legal_hold(self):
        for index, response in enumerate(
            ({}, {"LegalHold": {}}, {"LegalHold": {"Status": "UNKNOWN"}},
             {"LegalHold": {"Status": []}}, {"LegalHold": None})
        ):
            with self.subTest(response=response):
                args = self._args(self._run_directory())
                args.receipt = self.root / f"receipt-invalid-{index}.json"
                with patch("archive_pqc_run.aws_json",
                           side_effect=self._aws_responder(args, legal_hold=response)):
                    with self.assertRaisesRegex(ValueError, "Legal-hold status"):
                        archive(args)
                receipt = json.loads(args.receipt.read_text())
                self.assertIs(receipt["complete"], False)
                self.assertIs(receipt["objects"][0]["verified"], False)
                self.assertEqual(receipt["objects"][0]["version_id"], "synthetic-version")

    def test_archive_records_unset_legal_hold_as_off(self):
        args = self._args(self._run_directory())
        failure = subprocess.CalledProcessError(
            1, ["aws", "s3api", "get-object-legal-hold"],
            stderr=("An error occurred (NoSuchObjectLockConfiguration) when calling "
                    "the GetObjectLegalHold operation: The specified object does not "
                    "have a ObjectLock configuration"),
        )
        responder = self._aws_responder(args)

        def responder_with_unset_hold(profile, region, *operation):
            if operation[:2] == ("s3api", "get-object-legal-hold"):
                return aws_json(profile, region, *operation)
            return responder(profile, region, *operation)

        with patch("archive_pqc_run.aws_json", side_effect=responder_with_unset_hold), patch(
            "archive_pqc_run.subprocess.run", side_effect=failure
        ):
            archive(args)
        receipt = json.loads(args.receipt.read_text())
        entry = receipt["objects"][0]
        self.assertIs(receipt["complete"], True)
        self.assertIs(entry["verified"], True)
        self.assertEqual(entry["legal_hold_status"], "OFF")
        self.assertEqual(entry["version_id"], "synthetic-version")

    def test_archive_propagates_other_legal_hold_errors(self):
        for index, error in enumerate((
            "An error occurred (AccessDenied) when calling the GetObjectLegalHold operation: denied",
            "An error occurred (AccessDenied) when calling the GetObjectLegalHold operation: "
            "NoSuchObjectLockConfiguration",
            "An error occurred (NoSuchObjectLockConfiguration) when calling "
            "the HeadObject operation: missing",
        )):
            with self.subTest(error=error):
                args = self._args(self._run_directory())
                args.receipt = self.root / f"receipt-error-{index}.json"
                failure = subprocess.CalledProcessError(
                    1, ["aws", "s3api", "get-object-legal-hold"], stderr=error,
                )
                responder = self._aws_responder(args)

                def responder_with_denial(profile, region, *operation):
                    if operation[:2] == ("s3api", "get-object-legal-hold"):
                        return aws_json(profile, region, *operation)
                    return responder(profile, region, *operation)

                with patch("archive_pqc_run.aws_json", side_effect=responder_with_denial), patch(
                    "archive_pqc_run.subprocess.run", side_effect=failure
                ):
                    with self.assertRaises(ValueError) as raised:
                        archive(args)
                self.assertIs(raised.exception.__cause__, failure)
                self.assertIn(error, str(raised.exception))
                receipt = json.loads(args.receipt.read_text())
                self.assertIs(receipt["complete"], False)
                self.assertIs(receipt["objects"][0]["verified"], False)
                self.assertEqual(receipt["objects"][0]["version_id"], "synthetic-version")

    def test_archive_incomplete_or_tampered_never_calls_aws(self):
        for finalizable, tamper in ((False, False), (True, True)):
            directory = self._run_directory(finalizable=finalizable)
            if tamper:
                (directory / "test.log").write_text("changed after manifest\n")
            args = self._args(directory)
            with self.subTest(finalizable=finalizable, tamper=tamper), patch(
                "archive_pqc_run.aws_json"
            ) as aws:
                with self.assertRaises(ValueError):
                    archive(args)
                aws.assert_not_called()
                self.assertFalse(args.receipt.exists())

    def test_wrong_identity_never_uploads(self):
        directory = self._run_directory()
        args = self._args(directory)
        responder = self._aws_responder(args, wrong_account=True)
        with patch("archive_pqc_run.aws_json", side_effect=responder) as aws:
            with self.assertRaises(ValueError):
                archive(args)
            self.assertFalse(any(call.args[2:4] == ("s3api", "put-object")
                                 for call in aws.call_args_list))

    def test_missing_bucket_encryption_refuses_upload(self):
        directory = self._run_directory()
        args = self._args(directory)
        with patch("archive_pqc_run.aws_json",
                   side_effect=self._aws_responder(args, no_encryption=True)) as aws:
            with self.assertRaises(ValueError):
                archive(args)
            self.assertFalse(any(call.args[2:4] == ("s3api", "put-object")
                                 for call in aws.call_args_list))
        self.assertFalse(args.receipt.exists())

    def test_tls_probe_requires_actual_hybrid_group_and_verified_cert(self):
        zsh = shutil.which("zsh")
        if not zsh:
            self.skipTest("zsh unavailable")
        fake = self.root / "fake-openssl"
        script = Path(__file__).parents[1] / "mcp-siem-bundle/pqc_verification/probe_pqc_tls_govcloud.zsh"
        fake.write_text("""#!/bin/sh
case "$1" in
  version) echo "OpenSSL 3.5.0 test"; exit 0 ;;
  list) echo "X25519MLKEM768"; exit 0 ;;
  s_client)
    if [ "${FAKE_TLS_MODE:-pass}" = "bad-version" ]; then
      echo "Verification: OK"
      echo "Negotiated TLS1.3 group: x25519"
    elif [ "${FAKE_TLS_MODE:-pass}" = "bad-cert" ]; then
      echo "Verification error: certificate verify failed"
      echo "Negotiated TLS1.3 group: X25519MLKEM768"
      exit 1
    elif [ "${FAKE_TLS_MODE:-pass}" = "bad-group" ] && echo "$*" | grep -q -- "-groups"; then
      echo "Verification: OK"
      echo "Negotiated TLS1.3 group: x25519"
    else
      echo "Verification: OK"
      echo "Negotiated TLS1.3 group: X25519MLKEM768"
    fi
    exit 0
    ;;
esac
exit 2
""")
        fake.chmod(0o700)
        logs = self.root / "logs-pass"
        logs.mkdir()
        env = os.environ | {"OPENSSL_BIN": str(fake), "PQC_ENDPOINTS": "service.example:443",
                            "PQC_PROBE_LOG_DIR": str(logs)}
        result = subprocess.run([zsh, str(script)], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        for mode, expected in (("bad-group", 2), ("bad-version", 2), ("bad-cert", 2)):
            env["FAKE_TLS_MODE"] = mode
            mode_logs = self.root / f"logs-{mode}"
            mode_logs.mkdir()
            env["PQC_PROBE_LOG_DIR"] = str(mode_logs)
            result = subprocess.run([zsh, str(script)], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, mode)

    def test_acvp_finalizer_requires_all_suites_and_pinned_vectors(self):
        junit = self.root / "junit.xml"
        pins = self.root / "pins.json"
        adapter = self.root / "adapter.json"
        cases = "".join(f'<testcase name="{name}"/>' for name in sorted(EXPECTED_TESTS))
        junit.write_text(f"<testsuite>{cases}</testsuite>")
        digests = {
            f"{folder}/{name}": "a" * 64
            for folder in EXPECTED_FOLDERS
            for name in ("prompt.json", "expectedResults.json")
        }
        pins.write_text(json.dumps({"vector_sha256": digests,
                                    "pin_manifest_sha256": "b" * 64}))
        valid_adapter = {
            "module": "application.pqc_adapter",
            "factory": "create_pqc_adapter",
            "source_file": "pqc_adapter.py",
            "source_sha256": "c" * 64,
        }
        adapter.write_text(json.dumps(valid_adapter))
        self.assertTrue(validate_acvp(junit, pins, adapter)["passed"])

        adapter.unlink()
        self.assertFalse(validate_acvp(junit, pins, adapter)["passed"])

        for content in ("{broken", "[]"):
            with self.subTest(adapter_content=content):
                adapter.write_text(content)
                self.assertFalse(validate_acvp(junit, pins, adapter)["passed"])

        invalid_adapter_reports = [{}]
        for field in valid_adapter:
            missing = valid_adapter.copy()
            del missing[field]
            invalid_adapter_reports.extend((missing, valid_adapter | {field: ""}))
        invalid_adapter_reports.append(
            valid_adapter | {"source_sha256": "not-a-64-character-digest"})
        for invalid_adapter in invalid_adapter_reports:
            with self.subTest(invalid_adapter=invalid_adapter):
                adapter.write_text(json.dumps(invalid_adapter))
                self.assertFalse(validate_acvp(junit, pins, adapter)["passed"])

        adapter.write_text(json.dumps(valid_adapter))
        junit.write_text("<testsuite><testcase name='test_fips203_ml_kem_keygen'/></testsuite>")
        self.assertFalse(validate_acvp(junit, pins, adapter)["passed"])


if __name__ == "__main__":
    unittest.main()
