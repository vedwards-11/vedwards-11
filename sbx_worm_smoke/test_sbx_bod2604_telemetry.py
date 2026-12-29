import copy
import hashlib
import io
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import rfc8785
from botocore.exceptions import ClientError

from sbx_worm_smoke import verifier


NOW = datetime(2026, 12, 29, 21, 0, tzinfo=timezone.utc)
BUCKET = "worm-test"
SANDBOX = "sbx-eval-20261229-1234abcd"
KEY = f"sk-asset/ve-case/sandbox-telemetry/2026/12/{SANDBOX}.jcs.json"
VERSION = "receipt-version"


def receipt_and_raw():
    raw = {name: ("evidence:" + name).encode() for name in sorted(verifier.STREAMS)}
    receipt = {
        "schema_version": "1.0.0",
        "control_id": "CTRL-SBX-BOD2604-2026-12",
        "baseline_ref": "TFG-ADDEWA-FED-2026-Q4-ARCHIVE",
        "sandbox_id": SANDBOX,
        "session_id": "sess-example",
        "principal_arn": "arn:aws:iam::123456789012:role/eval-sandbox-ephemeral",
        "compute_resource_arn": "",
        "private_ip_rfc1918": "10.240.18.42",
        "private_ip_rfc4193": "fd12:3456:789a:1::42",
        "session_start_utc": "2026-12-29T20:59:00Z",
        "pre_teardown_capture_utc": "2026-12-29T21:00:00Z",
        "teardown_authorized": True,
        "pqc_work_allowlist_tag": "PQC-X25519MLKEM768-AUDIT",
        "sigma_cisa_20261215_alerts": 0,
        "fega_gate_action": "ALLOW",
        "artifacts_captured": [
            {"stream": stream, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for stream, data in raw.items()
        ],
        "worm_object_lock_mode": "GOVERNANCE",
        "worm_retention_days": 1,
    }
    return receipt, raw


class FakeS3:
    def __init__(self):
        self.receipt, self.raw = receipt_and_raw()
        self.receipt_bytes = None
        self.head = {
            "VersionId": VERSION,
            "LastModified": NOW,
            "ObjectLockMode": "GOVERNANCE",
            "ObjectLockRetainUntilDate": NOW + timedelta(days=1),
            "ResponseMetadata": {"HTTPHeaders": {"date": "Tue, 29 Dec 2026 21:00:00 GMT"}},
        }
        self.tags = [{"Key": "existing", "Value": "keep"}]
        self.calls = []
        self.tag_failure = False

    def head_object(self, **kwargs):
        self.calls.append(("head", kwargs))
        return self.head

    def get_object(self, **kwargs):
        self.calls.append(("get", kwargs))
        if "VersionId" in kwargs:
            data = self.receipt_bytes if self.receipt_bytes is not None else rfc8785.dumps(self.receipt)
            return {"Body": io.BytesIO(data), "VersionId": VERSION}
        stream = kwargs["Key"].rsplit("/", 1)[-1][:-4]
        return {"Body": io.BytesIO(self.raw[stream])}

    def get_object_tagging(self, **kwargs):
        self.calls.append(("get_tags", kwargs))
        return {"TagSet": copy.deepcopy(self.tags)}

    def put_object_tagging(self, **kwargs):
        self.calls.append(("put_tags", kwargs))
        if self.tag_failure:
            raise RuntimeError("tagging failed")
        self.tags = kwargs["Tagging"]["TagSet"]


class FakeDynamo:
    def __init__(self):
        self.sessions = set()
        self.calls = []

    def put_item(self, **kwargs):
        self.calls.append(kwargs)
        session = kwargs["Item"]["session_id"]["S"]
        if session in self.sessions:
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem")
        self.sessions.add(session)


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.s3 = FakeS3()
        self.ddb = FakeDynamo()
        self.event = {"detail": {"bucket": {"name": BUCKET}, "object": {"key": KEY, "version-id": VERSION}}}
        self.env = patch.dict(os.environ, {"BUCKET_NAME": BUCKET, "REPLAY_TABLE": "replay-table"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = patch.object(verifier.boto3, "client", side_effect=lambda name: {"s3": self.s3, "dynamodb": self.ddb}[name])
        self.mock_client = self.client.start()
        self.addCleanup(self.client.stop)

    def invoke(self):
        return verifier.lambda_handler(self.event, None)

    def assert_rejected_before_claim(self):
        with self.assertRaises((ValueError, KeyError)):
            self.invoke()
        self.assertEqual(self.ddb.calls, [])
        self.assertFalse(any(call[0] == "put_tags" for call in self.s3.calls))

    def test_valid_receipt_verifies_claims_and_tags_exact_version(self):
        self.assertEqual(self.invoke(), {
            "status": "VERIFIED_AND_TAGGED",
            "session_id": "sess-example",
            "s3_server_utc": "2026-12-29T21:00:00Z",
        })
        self.assertEqual(self.mock_client.call_args_list[0].args, ("s3",))
        self.assertEqual(self.mock_client.call_args_list[1].args, ("dynamodb",))
        self.assertTrue(all(not call.kwargs for call in self.mock_client.call_args_list))
        self.assertEqual(self.ddb.calls, [{
            "TableName": "replay-table",
            "Item": {"session_id": {"S": "sess-example"}},
            "ConditionExpression": "attribute_not_exists(session_id)",
        }])
        put = [args for name, args in self.s3.calls if name == "put_tags"][0]
        self.assertEqual(put, {
            "Bucket": BUCKET, "Key": KEY, "VersionId": VERSION,
            "Tagging": {"TagSet": [
                {"Key": "existing", "Value": "keep"},
                {"Key": "verification_status", "Value": "VERIFIED"},
            ]},
        })
        raw_keys = {args["Key"] for name, args in self.s3.calls if name == "get" and "VersionId" not in args}
        self.assertEqual(raw_keys, {
            f"sk-asset/ve-case/raw-streams/{SANDBOX}/{stream}.bin" for stream in verifier.STREAMS
        })

    def test_replay_different_key_rejected_and_different_session_allowed(self):
        self.invoke()
        self.event["detail"]["object"]["key"] = KEY.replace(".jcs.json", "-replay.jcs.json")
        with self.assertRaisesRegex(ValueError, "Replay detected"):
            self.invoke()
        self.assertEqual(sum(name == "put_tags" for name, _ in self.s3.calls), 1)
        self.s3.receipt["session_id"] = "sess-other"
        self.assertEqual(self.invoke()["session_id"], "sess-other")

    def test_replay_named_receipt_is_valid_for_a_fresh_session(self):
        self.event["detail"]["object"]["key"] = KEY.replace(".jcs.json", "-replay.jcs.json")
        self.assertEqual(self.invoke()["status"], "VERIFIED_AND_TAGGED")

    def test_valid_sts_and_iam_caller_arns(self):
        arns = [
            "arn:aws:sts::123456789012:assumed-role/MyRole/my-session",
            "arn:aws-us-gov:sts::123456789012:federated-user/alice",
            "arn:aws:iam::000000000000:user/localstack",
            "arn:aws:iam::123456789012:user/team/alice",
            "arn:aws:iam::123456789012:root",
        ]
        for arn in arns:
            with self.subTest(arn=arn):
                self.setUpFresh()
                self.s3.receipt["principal_arn"] = arn
                self.assertEqual(self.invoke()["status"], "VERIFIED_AND_TAGGED")

    def test_invalid_sts_and_iam_caller_arns(self):
        for arn in (
            "arn:aws:sts::123456789012:assumed-role/role",
            "arn:aws:iam::123456789012:user/",
            "arn:aws:sts::123:assumed-role/role/session",
            "arn:aws:s3::123456789012:user/example",
        ):
            with self.subTest(arn=arn):
                self.setUpFresh()
                self.s3.receipt["principal_arn"] = arn
                self.assert_rejected_before_claim()

    def test_tampered_artifacts_rejected(self):
        for mutation in ("content", "size", "digest", "missing", "duplicate"):
            with self.subTest(mutation=mutation):
                self.setUpFresh()
                artifact = self.s3.receipt["artifacts_captured"][0]
                if mutation == "content":
                    original = self.s3.raw[artifact["stream"]]
                    self.s3.raw[artifact["stream"]] = bytes([original[0] ^ 1]) + original[1:]
                elif mutation == "size":
                    artifact["size_bytes"] += 1
                elif mutation == "digest":
                    artifact["sha256"] = "0" * 64
                elif mutation == "missing":
                    self.s3.receipt["artifacts_captured"].pop()
                else:
                    self.s3.receipt["artifacts_captured"][1] = copy.deepcopy(artifact)
                self.assert_rejected_before_claim()

    def setUpFresh(self):
        self.s3 = FakeS3()
        self.ddb = FakeDynamo()

    def test_noncanonical_invalid_utf8_and_duplicate_json_key_rejected(self):
        canonical = rfc8785.dumps(self.s3.receipt)
        for bad in (json.dumps(self.s3.receipt).encode(), canonical + b"\n", b"\xff", b'{"a":1,"a":2}'):
            with self.subTest(data=bad[:20]):
                self.setUpFresh()
                self.s3.receipt_bytes = bad
                self.assert_rejected_before_claim()

    def test_schema_fields_and_control_conditions_rejected(self):
        mutations = [
            ("schema_version", "2.0"), ("teardown_authorized", False),
            ("sigma_cisa_20261215_alerts", False), ("fega_gate_action", "DENY"),
            ("session_id", ""), ("sandbox_id", "../outside"),
            ("private_ip_rfc1918", "127.0.0.1"), ("private_ip_rfc4193", "::1"),
            ("session_start_utc", "2026-12-30T00:00:00Z"),
            ("worm_retention_days", True), ("principal_arn", "invalid"),
        ]
        for field, value in mutations:
            with self.subTest(field=field):
                self.setUpFresh()
                self.s3.receipt[field] = value
                self.assert_rejected_before_claim()
        self.setUpFresh()
        del self.s3.receipt["control_id"]
        self.assert_rejected_before_claim()

    def test_event_bucket_key_version_and_sandbox_binding(self):
        changes = [
            ("bucket", "other"), ("key", "unrelated/receipt.jcs.json"),
            ("key", KEY.replace(SANDBOX, "another-sandbox")),
            ("version-id", "null"), ("version-id", ""),
        ]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                self.setUpFresh()
                self.event = {"detail": {"bucket": {"name": BUCKET}, "object": {"key": KEY, "version-id": VERSION}}}
                if field == "bucket":
                    self.event["detail"]["bucket"]["name"] = value
                else:
                    self.event["detail"]["object"][field] = value
                self.assert_rejected_before_claim()

    def test_missing_expired_insufficient_or_wrong_lock_and_version_rejected(self):
        changes = [
            ("ObjectLockMode", None), ("ObjectLockMode", "COMPLIANCE"),
            ("ObjectLockRetainUntilDate", NOW - timedelta(seconds=1)),
            ("ObjectLockRetainUntilDate", NOW + timedelta(hours=12)),
            ("ObjectLockRetainUntilDate", None), ("VersionId", "different"),
            ("LastModified", None), ("ResponseMetadata", {}),
        ]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                self.setUpFresh()
                self.s3.head[field] = value
                self.assert_rejected_before_claim()

    def test_retention_rounding_tolerates_one_second_but_not_more(self):
        self.s3.head["ObjectLockRetainUntilDate"] = NOW + timedelta(days=1, seconds=-1)
        self.assertEqual(self.invoke()["status"], "VERIFIED_AND_TAGGED")
        self.setUpFresh()
        self.s3.head["ObjectLockRetainUntilDate"] = NOW + timedelta(days=1, seconds=-2)
        self.assert_rejected_before_claim()

    def test_tagging_failure_does_not_return_success_or_release_claim(self):
        self.s3.tag_failure = True
        with self.assertRaisesRegex(RuntimeError, "tagging failed"):
            self.invoke()
        self.assertEqual(self.ddb.sessions, {"sess-example"})
        self.s3.tag_failure = False
        with self.assertRaisesRegex(ValueError, "Replay detected"):
            self.invoke()

    def test_s3_and_dynamodb_failures_never_tag_or_report_success(self):
        with patch.object(self.s3, "get_object", side_effect=RuntimeError("S3 unavailable")):
            with self.assertRaisesRegex(RuntimeError, "S3 unavailable"):
                self.invoke()
        self.assertEqual(self.ddb.calls, [])
        self.assertFalse(any(name == "put_tags" for name, _ in self.s3.calls))
        with patch.object(self.ddb, "put_item", side_effect=ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "PutItem"
        )):
            with self.assertRaises(ClientError):
                self.invoke()
        self.assertFalse(any(name == "put_tags" for name, _ in self.s3.calls))


if __name__ == "__main__":
    unittest.main()
