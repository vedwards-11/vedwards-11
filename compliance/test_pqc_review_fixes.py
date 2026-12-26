import argparse
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from archive_pqc_run import (
    ACK,
    _exception_detail,
    archive,
    aws_json,
    read_manifest,
    sha256_file as archive_sha256_file,
)
from snapshot_pqc_cbom import snapshot
from write_pqc_run_status import REQUIRED
from write_pqc_sha256_manifest import sha256_file


class PqcReviewFixTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _run_directory(self):
        run_dir = self.root / "run"
        run_dir.mkdir()
        status = {
            "finalizable": True,
            "required_gates": list(REQUIRED),
            "checks": {gate: {"status": "PASS"} for gate in REQUIRED},
        }
        (run_dir / "pqc_finalization_status.json").write_text(json.dumps(status))
        (run_dir / "test.log").write_text("evidence\n")
        status_digest = hashlib.sha256(
            (run_dir / "pqc_finalization_status.json").read_bytes()
        ).hexdigest()
        digest = hashlib.sha256((run_dir / "test.log").read_bytes()).hexdigest()
        (run_dir / "pqc_verification_suite.sha256").write_text(
            f"{status_digest}  pqc_finalization_status.json\n"
            f"{digest}  test.log\n"
        )
        return run_dir

    def _args(self, run_dir):
        return argparse.Namespace(
            run_dir=run_dir,
            run_id="pqc-review-test",
            profile="test-profile",
            region="us-gov-west-1",
            account="123456789012",
            bucket="pqc-test-bucket",
            prefix="evidence/pqc",
            retain_until="2099-01-01T00:00:00Z",
            receipt=self.root / "receipt.json",
            acknowledgement=ACK,
        )

    def test_archive_requires_exact_canonical_gate_contract(self):
        run_dir = self._run_directory()
        status_path = run_dir / "pqc_finalization_status.json"
        status = json.loads(status_path.read_text())
        status["required_gates"] = list(REQUIRED)[:-1]
        status_path.write_text(json.dumps(status))

        with patch("archive_pqc_run.aws_json") as aws:
            with self.assertRaisesRegex(ValueError, "canonical PQC gate contract"):
                archive(self._args(run_dir))
        aws.assert_not_called()

    def test_archive_error_detail_preserves_aws_stderr(self):
        failure = subprocess.CalledProcessError(
            1,
            ["aws", "s3api", "put-object"],
            stderr="An error occurred (PreconditionFailed): key already exists",
        )
        detail = _exception_detail(failure)
        self.assertIn("PreconditionFailed", detail)
        self.assertIn("key already exists", detail)
        with patch("archive_pqc_run.subprocess.run", side_effect=failure):
            with self.assertRaisesRegex(
                ValueError, "PreconditionFailed.*key already exists"
            ):
                aws_json("test-profile", "us-gov-west-1", "s3api", "put-object")

    def test_manifest_revalidation_hashes_in_bounded_chunks(self):
        evidence = self.root / "test.log"
        evidence.write_bytes(b"x" * (1024 * 1024 + 17))
        digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
        (self.root / "pqc_verification_suite.sha256").write_text(
            f"{digest}  test.log\n"
        )

        with patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes used")):
            paths = read_manifest(self.root)
        self.assertEqual([path.name for path in paths], ["test.log"])

        with patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes used")):
            actual = archive_sha256_file(evidence)
        self.assertEqual(actual, digest)

    def test_archive_tarball_checksum_never_uses_read_bytes(self):
        run_dir = self._run_directory()
        args = self._args(run_dir)

        def responder(profile, region, *operation):
            command = operation[:2]
            if command == ("sts", "get-caller-identity"):
                return {"Account": args.account,
                        "Arn": "arn:aws-us-gov:iam::123456789012:role/test"}
            if command == ("s3api", "get-object-lock-configuration"):
                return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}
            if command == ("s3api", "get-bucket-versioning"):
                return {"Status": "Enabled"}
            if command == ("s3api", "get-bucket-location"):
                return {"LocationConstraint": args.region}
            if command == ("s3api", "get-bucket-encryption"):
                return {"ServerSideEncryptionConfiguration": {"Rules": [
                    {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}
            if command == ("s3api", "put-object"):
                body = Path(operation[operation.index("--body") + 1])
                responder.length = body.stat().st_size
                responder.checksum = operation[
                    operation.index("--checksum-sha256") + 1
                ]
                return {"VersionId": "synthetic-version"}
            if command == ("s3api", "head-object"):
                return {
                    "ChecksumSHA256": responder.checksum,
                    "ObjectLockMode": "COMPLIANCE",
                    "ServerSideEncryption": "AES256",
                    "ObjectLockRetainUntilDate": args.retain_until,
                    "ContentLength": responder.length,
                }
            if command == ("s3api", "get-object-legal-hold"):
                return {"LegalHold": {"Status": "OFF"}}
            self.fail(f"Unexpected AWS operation: {operation}")

        with patch("archive_pqc_run.aws_json", side_effect=responder):
            with patch.object(Path, "read_bytes",
                              side_effect=AssertionError("read_bytes used")):
                archive(args)
        self.assertTrue(json.loads(args.receipt.read_text())["complete"])

    def test_snapshot_requires_lowercase_hex_sha256(self):
        source = self.root / "cbom.json"
        evidence = self.root / "evidence.log"
        evidence.write_text("observed")
        digest = hashlib.sha256(evidence.read_bytes()).hexdigest().upper()
        source.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [{
                "type": "cryptographic-asset",
                "name": "asset",
                "properties": [
                    {"name": "pqc:evidence-file", "value": evidence.name},
                    {"name": "pqc:evidence-sha256", "value": digest},
                ],
            }],
        }))

        with self.assertRaisesRegex(ValueError, "SHA-256 digest"):
            snapshot(source, self.root, self.root / "snapshot")

    def test_snapshot_rehashes_each_source_before_dedup_destination(self):
        first = self.root / "first.log"
        second = self.root / "second.log"
        first.write_text("first")
        second.write_text("changed")
        digest = hashlib.sha256(first.read_bytes()).hexdigest()
        source = self.root / "cbom.json"
        source.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "type": "cryptographic-asset",
                    "name": "asset-one",
                    "properties": [
                        {"name": "pqc:evidence-file", "value": first.name},
                        {"name": "pqc:evidence-sha256", "value": digest},
                    ],
                },
                {
                    "type": "cryptographic-asset",
                    "name": "asset-two",
                    "properties": [
                        {"name": "pqc:evidence-file", "value": second.name},
                        {"name": "pqc:evidence-sha256", "value": digest},
                    ],
                },
            ],
        }))

        with self.assertRaisesRegex(ValueError, "do not match"):
            snapshot(source, self.root, self.root / "snapshot")

    def test_manifest_hashes_files_without_read_bytes(self):
        evidence = self.root / "evidence.log"
        evidence.write_bytes(b"x" * (1024 * 1024 + 17))
        expected = hashlib.sha256(evidence.read_bytes()).hexdigest()

        with patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes used")):
            actual = sha256_file(evidence)
        self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
