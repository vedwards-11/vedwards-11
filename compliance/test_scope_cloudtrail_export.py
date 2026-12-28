import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

COMPLIANCE = Path(__file__).resolve().parent
START, END = "2026-12-26T00:00:00Z", "2026-12-27T23:59:59Z"
BUCKET = "evidence-bucket"


def event(time, group="X25519MLKEM768", bucket=BUCKET, **extra):
    return {"eventSource": "s3.amazonaws.com", "eventTime": time, "eventCategory": "Data",
            "requestParameters": {"bucketName": bucket}, "tlsDetails": {"keyExchange": group},
            **extra}


class ScopeCloudTrailExportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.source = self.work / "raw"
        self.source.mkdir()
        self.export = self.source / "cloudtrail_s3_raw.json"
        self.output = self.work / "scoped"

    def write_export(self, records, delivery_end="2026-12-28"):
        data = gzip.compress(json.dumps({"Records": records}).encode())
        (self.source / "source-000000.json.gz").write_bytes(data)
        (self.source / "sources.json").write_text(json.dumps({
            "delivery_start_date": "2026-12-26", "delivery_end_date": delivery_end,
            "sources": [{"key": "k", "file": "source-000000.json.gz",
                         "sha256": hashlib.sha256(data).hexdigest()}],
        }))
        self.export.write_text(json.dumps({"Records": records}))

    def scope(self, start=START, end=END):
        return subprocess.run(
            [sys.executable, str(COMPLIANCE / "scope_cloudtrail_export.py"), str(self.export),
             "--start-utc", start, "--end-utc", end, "--bucket", BUCKET,
             "--output-dir", str(self.output)], capture_output=True, text=True)

    def audit(self, path):
        return subprocess.run(
            [sys.executable, str(COMPLIANCE / "audit_pqc_cloudtrail.py"), str(path),
             "--start-utc", START, "--end-utc", END], capture_output=True, text=True).returncode

    def record(self):
        return json.loads((self.output / "scope_record.json").read_text())

    def test_only_out_of_window_records_are_excluded_and_accounted_for(self):
        self.write_export([event("2026-12-25T23:59:59Z"), event(START), event(END),
                           event("2026-12-28T00:00:00Z"), event("2026-12-28T00:00:01Z")])
        before = self.export.read_bytes()
        self.assertNotEqual(self.audit(self.export), 0)

        result = self.scope()

        self.assertEqual(result.returncode, 0, result.stderr)
        scoped = self.output / "cloudtrail_scoped.json"
        self.assertEqual(self.audit(scoped), 0)
        self.assertEqual(self.export.read_bytes(), before)
        record = self.record()
        self.assertEqual(record["source_export_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(record["scoped_export_sha256"],
                         hashlib.sha256(scoped.read_bytes()).hexdigest())
        self.assertEqual((record["source_record_count"], record["kept_record_count"],
                          record["excluded_before_window_count"],
                          record["excluded_after_window_count"]), (5, 2, 1, 2))

    def test_unfavourable_and_malformed_records_are_kept_and_still_fail_the_audit(self):
        untimed = event(START)
        untimed["eventTime"] = "unknown"
        sourceless = event("2026-12-28T01:00:00Z")
        del sourceless["eventSource"]
        for name, bad in (("classical", event(START, group="x25519")),
                          ("missing key exchange", event(START, tlsDetails=None)),
                          ("unparseable time", untimed), ("no event source", sourceless)):
            with self.subTest(name):
                self.output = self.work / name.replace(" ", "-")
                self.write_export([event(START), bad])
                self.assertEqual(self.scope().returncode, 0)
                self.assertEqual(self.record()["kept_record_count"], 2)
                self.assertNotEqual(self.audit(self.output / "cloudtrail_scoped.json"), 0)

    def test_no_data_events_for_the_bucket_is_an_error(self):
        self.write_export([event(START, bucket="other"),
                           event(START, eventCategory="Management"),
                           event("2026-12-28T00:00:00Z")])
        result = self.scope()
        self.assertEqual(result.returncode, 2)
        self.assertIn("not evidence for that bucket", result.stderr)
        self.assertFalse(self.output.exists())

    def test_untimed_bucket_events_do_not_satisfy_in_window_count(self):
        for value in (None, "unknown", 123, "2026-12-27T23:59:59"):
            with self.subTest(value=value):
                self.write_export([event(value)])
                result = self.scope()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.output.exists())

    def test_untimed_events_remain_when_in_window_bucket_event_exists(self):
        self.write_export([event(START), event("unknown")])
        result = self.scope()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.record()["bucket_data_event_count"], 1)
        self.assertEqual(self.record()["kept_record_count"], 2)
        self.assertNotEqual(self.audit(self.output / "cloudtrail_scoped.json"), 0)

    def test_fetch_must_include_a_delivery_date_after_window(self):
        self.write_export([event(START)], delivery_end="2026-12-27")
        result = self.scope()
        self.assertEqual(result.returncode, 1)
        self.assertIn("delivery date after the window", result.stderr)
        self.assertFalse(self.output.exists())

    def test_altered_export_or_original_log_publishes_nothing(self):
        for target in (self.export, self.source / "source-000000.json.gz"):
            with self.subTest(target.name):
                self.write_export([event(START), event(END, group="x25519")])
                altered = json.dumps({"Records": [event(START)]}).encode()
                target.write_bytes(altered if target == self.export else gzip.compress(altered))
                self.assertEqual(self.scope().returncode, 1)
                self.assertFalse(self.output.exists())

    def test_window_beyond_fetched_delivery_dates_is_rejected(self):
        self.write_export([event(START)])
        for window in (("2026-12-25T23:00:00Z", END), (START, "2026-12-29T00:00:00Z")):
            with self.subTest(window):
                self.assertEqual(self.scope(*window).returncode, 1)
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
