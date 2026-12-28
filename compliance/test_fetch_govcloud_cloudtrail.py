import gzip
import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import fetch_govcloud_cloudtrail as fetch
from audit_pqc_cloudtrail import audit


class GovCloudFetchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "evidence"
        self.args = [
            "fetch", "--bucket", "trail", "--caller-account", "123456789012",
            "--bucket-owner", "123456789012", "--trail-prefix",
            "AWSLogs/123456789012/CloudTrail/us-gov-west-1",
            "--start-date", "2026-12-28", "--end-date", "2026-12-28",
            "--output-dir", str(self.output),
        ]
        self.records = [
            {"eventSource": "s3.amazonaws.com", "eventTime": "2026-12-28T12:00:00Z",
             "tlsDetails": {"keyExchange": group}}
            for group in ("X25519MLKEM768", "X25519")
        ]

    def response(self, command, **kwargs):
        self.assertIn("techsavvy-govcloud", command)
        self.assertEqual(kwargs["env"]["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
        if "get-caller-identity" in command:
            data = {"Account": "123456789012", "Arn": "arn:aws-us-gov:iam::123456789012:user/a"}
        elif "get-bucket-location" in command:
            data = {"LocationConstraint": "us-gov-west-1"}
        elif "list-objects-v2" in command:
            data = {"Contents": [{"Key": "one.json.gz"}]}
        elif "get-object" in command:
            Path(command[-3]).write_bytes(gzip.compress(json.dumps({"Records": self.records}).encode()))
            data = {}
        else:
            self.fail(f"unexpected command: {command}")
        return subprocess.CompletedProcess(command, 0, json.dumps(data).encode())

    def test_retains_unfiltered_evidence_and_auditor_rejects_classical(self):
        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", self.response):
            fetch.main()
        export = self.output / "cloudtrail_s3_raw.json"
        self.assertEqual(json.loads(export.read_text())["Records"], self.records)
        result = audit(export, "s3.amazonaws.com", datetime(2026, 12, 28, tzinfo=timezone.utc),
                       datetime(2026, 12, 29, tzinfo=timezone.utc))
        self.assertFalse(result["passed"])
        self.assertEqual(result["classical_key_exchange_count"], 1)
        self.assertTrue((self.output / "source-000000.json.gz").is_file())

    def test_download_error_does_not_create_export(self):
        def fail_download(command, **kwargs):
            if "get-object" in command:
                raise subprocess.CalledProcessError(1, command)
            return self.response(command, **kwargs)

        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", fail_download):
            with self.assertRaises(subprocess.CalledProcessError):
                fetch.main()
        self.assertFalse((self.output / "cloudtrail_s3_raw.json").exists())

    def test_commercial_identity_is_rejected_before_bucket_access(self):
        def wrong_identity(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, json.dumps({
                "Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/a"
            }).encode())

        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", wrong_identity):
            with self.assertRaisesRegex(ValueError, "GovCloud"):
                fetch.main()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
