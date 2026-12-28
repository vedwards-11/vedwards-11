import gzip
import hashlib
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
        source = self.output / "source-000000.json.gz"
        self.assertTrue(source.is_file())
        manifest = json.loads((self.output / "sources.json").read_text())
        self.assertEqual(manifest["sources"], [{
            "key": "one.json.gz", "file": source.name,
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        }])
        self.assertFalse((self.output / ".cloudtrail_s3_raw.json.tmp").exists())

    def test_manifest_failure_does_not_create_export(self):
        original_dump = json.dump

        def fail_manifest(value, stream, *args, **kwargs):
            if Path(stream.name).name == ".sources.json.tmp":
                original_dump(value, stream, *args, **kwargs)
                raise OSError("manifest write failed")
            return original_dump(value, stream, *args, **kwargs)

        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", self.response):
            with patch.object(fetch.json, "dump", fail_manifest):
                with self.assertRaisesRegex(OSError, "manifest write failed"):
                    fetch.main()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_publication_is_atomic_and_follows_manifest(self):
        original_publish = fetch.publish_directory

        def check_publication(source, target):
            staged = Path(source)
            self.assertTrue((staged / "sources.json").is_file())
            export = staged / "cloudtrail_s3_raw.json"
            self.assertEqual(json.loads(export.read_text())["Records"], self.records)
            self.assertFalse(Path(target).exists())
            return original_publish(source, target)

        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", self.response):
            with patch.object(fetch, "publish_directory", side_effect=check_publication) as rename:
                fetch.main()
                rename.assert_called_once()
        self.assertTrue((self.output / "cloudtrail_s3_raw.json").is_file())

    def test_destination_created_during_retrieval_is_not_replaced(self):
        def create_destination(command, **kwargs):
            if "get-object" in command:
                self.output.mkdir()
            return self.response(command, **kwargs)

        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", create_destination):
            with self.assertRaises(FileExistsError):
                fetch.main()
        self.assertTrue(self.output.is_dir())
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(list(Path(self.temp.name).iterdir()), [self.output])

    @unittest.skipIf(fetch.os.name == "nt", "Windows publication does not use libc")
    def test_unavailable_atomic_rename_does_not_publish(self):
        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", self.response):
            with patch.object(fetch.sys, "platform", "linux"), \
                    patch.object(fetch.ctypes, "CDLL", return_value=object()):
                with self.assertRaisesRegex(OSError, "atomic no-replace"):
                    fetch.main()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_partial_export_write_is_cleaned_up(self):
        original_dump = json.dump

        def fail_export(value, stream, *args, **kwargs):
            if Path(stream.name).name == ".cloudtrail_s3_raw.json.tmp":
                original_dump(value, stream, *args, **kwargs)
                raise OSError("export write failed")
            return original_dump(value, stream, *args, **kwargs)

        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", self.response):
            with patch.object(fetch.json, "dump", fail_export):
                with self.assertRaisesRegex(OSError, "export write failed"):
                    fetch.main()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_failed_publication_cleans_temporary_export(self):
        with patch("sys.argv", self.args), patch.object(fetch.subprocess, "run", self.response):
            with patch.object(fetch, "publish_directory", side_effect=OSError("publish failed")):
                with self.assertRaisesRegex(OSError, "publish failed"):
                    fetch.main()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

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
