"""Focused regressions for archive durability and streaming review findings."""
import argparse
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import archive_mcp_siem_bundle as archive_module


class ArchiveReviewTests(unittest.TestCase):
    def test_sha256_file_streams_without_read_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.bin"
            path.write_bytes(b"a" * (1024 * 1024 + 17))
            with patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes used")):
                digest = archive_module.sha256_file(path)
        self.assertEqual(digest, hashlib.sha256(b"a" * (1024 * 1024 + 17)).hexdigest())

    def test_save_receipt_replaces_and_fsyncs_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "receipt.json"
            receipt.write_text('{"complete":false}\n')
            real_replace = archive_module.os.replace
            with patch.object(archive_module.os, "replace", wraps=real_replace) as replace:
                with patch.object(archive_module, "fsync_directory") as fsync_directory:
                    archive_module.save_receipt(receipt, {"complete": True, "objects": []})
            replace.assert_called_once()
            fsync_directory.assert_called_once_with(receipt.parent)
            self.assertTrue(json.loads(receipt.read_text())["complete"])

    def test_save_receipt_replace_failure_retains_original_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "receipt.json"
            original = '{"complete":false,"objects":[{"verified":true}]}\n'
            receipt.write_text(original)
            with patch.object(archive_module.os, "replace",
                              side_effect=OSError("simulated interrupted replacement")):
                with self.assertRaisesRegex(OSError, "simulated interrupted replacement"):
                    archive_module.save_receipt(
                        receipt, {"complete": True, "objects": [{"verified": True}]})
            self.assertEqual(receipt.read_text(), original)
            self.assertEqual(list(Path(directory).iterdir()), [receipt])

    def test_existing_receipt_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "receipt.json"
            original = '{"complete":true}\n'
            receipt.write_text(original)
            args = argparse.Namespace(receipt=receipt)
            with self.assertRaisesRegex(ValueError, "never overwrite"):
                archive_module.archive(args)
            self.assertEqual(receipt.read_text(), original)

    def test_aws_json_preserves_cli_error_detail(self):
        failure = subprocess.CalledProcessError(
            1, ["aws"], stderr="An error occurred (PreconditionFailed)")
        with patch.object(archive_module.subprocess, "run", side_effect=failure):
            with self.assertRaisesRegex(ValueError, "PreconditionFailed"):
                archive_module.aws_json("us-gov-west-1", "s3api", "put-object")
