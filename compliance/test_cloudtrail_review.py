import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from audit_pqc_cloudtrail import audit


class CloudTrailReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "cloudtrail.json"
        self.start = datetime(2026, 12, 24, tzinfo=timezone.utc)
        self.end = datetime(2026, 12, 25, tzinfo=timezone.utc)

    def test_invalid_event_source_fails_closed(self):
        self.path.write_text(json.dumps({"Records": [{
            "eventSource": None,
            "eventTime": "2026-12-24T12:00:00Z",
        }]}))

        result = audit(self.path, "s3.amazonaws.com", self.start, self.end)

        self.assertFalse(result["passed"])
        self.assertEqual(result["malformed_event_count"], 1)

    def test_null_record_counts_as_malformed(self):
        self.path.write_text(json.dumps({"Records": [None]}))

        result = audit(self.path, "s3.amazonaws.com", self.start, self.end)

        self.assertFalse(result["passed"])
        self.assertEqual(result["malformed_event_count"], 1)

    def test_duplicate_export_keys_reject_export(self):
        self.path.write_text('{"Records":[],"Records":[]}')

        result = audit(self.path, "s3.amazonaws.com", self.start, self.end)

        self.assertFalse(result["passed"])
        self.assertIn("DuplicateJSONKeyError", result["error"])

    def test_duplicate_embedded_payload_keys_count_as_malformed(self):
        self.path.write_text(json.dumps({"Events": [{
            "CloudTrailEvent": '{"eventSource":"s3.amazonaws.com",'
                               '"eventSource":"kms.amazonaws.com"}',
        }]}))

        result = audit(self.path, "s3.amazonaws.com", self.start, self.end)

        self.assertFalse(result["passed"])
        self.assertEqual(result["malformed_event_count"], 1)

    def test_invalid_expected_event_source_is_rejected(self):
        self.path.write_text("{}")

        result = audit(self.path, " ", self.start, self.end)

        self.assertFalse(result["passed"])
        self.assertIn("event source", result["error"])


if __name__ == "__main__":
    unittest.main()
