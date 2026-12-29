"""Out-of-band verifier for the SBX WORM smoke receipt."""

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

import boto3
import rfc8785
from botocore.exceptions import ClientError


STREAMS = frozenset({
    "local_file_access_ebpf",
    "volatile_process_net_state",
    "cloudtrail_pqc_kex_events",
})
FIELDS = frozenset({
    "schema_version", "control_id", "baseline_ref", "sandbox_id", "session_id",
    "principal_arn", "compute_resource_arn", "private_ip_rfc1918",
    "private_ip_rfc4193", "session_start_utc", "pre_teardown_capture_utc",
    "teardown_authorized", "pqc_work_allowlist_tag",
    "sigma_cisa_20261215_alerts", "fega_gate_action", "artifacts_captured",
    "worm_object_lock_mode", "worm_retention_days",
})
PREFIX = "sk-asset/ve-case"
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
RECEIPT_KEY = re.compile(
    rf"{PREFIX}/sandbox-telemetry/([0-9]{{4}})/([0-9]{{2}})/"
    r"([A-Za-z0-9][A-Za-z0-9_-]{0,127})\.jcs\.json\Z"
)


def _utc(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value
    ):
        raise ValueError("Invalid UTC timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _aware(value):
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Missing or invalid S3 timestamp")
    return value.astimezone(timezone.utc)


def _read_body(response):
    body = response["Body"]
    try:
        return body.read()
    finally:
        body.close()


def _validate_receipt(data, key):
    try:
        record = json.loads(data.decode("utf-8"))
        canonical = rfc8785.dumps(record)
    except (ValueError, UnicodeError, RecursionError, rfc8785.CanonicalizationError) as exc:
        raise ValueError("Invalid receipt JSON") from exc
    if canonical != data:
        raise ValueError("Receipt is not canonical RFC 8785 UTF-8")
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError("Invalid receipt fields")
    expected = {
        "schema_version": "1.0.0",
        "control_id": "CTRL-SBX-BOD2604-2026-12",
        "baseline_ref": "TFG-ADDEWA-FED-2026-Q4-ARCHIVE",
        "pqc_work_allowlist_tag": "PQC-X25519MLKEM768-AUDIT",
        "fega_gate_action": "ALLOW",
    }
    if any(record[name] != value for name, value in expected.items()):
        raise ValueError("Unexpected receipt schema or control fields")
    if record["teardown_authorized"] is not True or type(record["sigma_cisa_20261215_alerts"]) is not int or record["sigma_cisa_20261215_alerts"] != 0:
        raise ValueError("Receipt is not authorized")
    sandbox = record["sandbox_id"]
    session = record["session_id"]
    if not isinstance(sandbox, str) or not SAFE_ID.fullmatch(sandbox):
        raise ValueError("Invalid sandbox_id")
    if not isinstance(session, str) or not session.strip() or len(session.encode("utf-8")) > 1024:
        raise ValueError("Invalid session_id")
    match = RECEIPT_KEY.fullmatch(key)
    if not match or match[3] not in (sandbox, sandbox + "-replay"):
        raise ValueError("Receipt key does not match sandbox_id")
    if not 1 <= int(match[2]) <= 12 or int(match[1]) == 0:
        raise ValueError("Invalid receipt key date")
    if not isinstance(record["principal_arn"], str) or not re.fullmatch(
        r"arn:[a-z0-9-]+:(?:"
        r"iam::[0-9]{12}:(?:root|(?:user|role)/[A-Za-z0-9+=,.@_/-]+)"
        r"|sts::[0-9]{12}:(?:assumed-role/[A-Za-z0-9+=,.@_-]+/"
        r"[A-Za-z0-9+=,.@_-]+|federated-user/[A-Za-z0-9+=,.@_-]+))",
        record["principal_arn"],
    ):
        raise ValueError("Invalid principal ARN")
    if not isinstance(record["compute_resource_arn"], str):
        raise ValueError("Invalid compute resource ARN")
    try:
        v4 = ipaddress.ip_address(record["private_ip_rfc1918"])
        v6 = ipaddress.ip_address(record["private_ip_rfc4193"])
        if not any(v4 in ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) or v6 not in ipaddress.ip_network("fc00::/7"):
            raise ValueError
    except ValueError as exc:
        raise ValueError("Invalid private IP addresses") from exc
    if _utc(record["session_start_utc"]) > _utc(record["pre_teardown_capture_utc"]):
        raise ValueError("Capture precedes session start")
    if record["worm_object_lock_mode"] not in ("GOVERNANCE", "COMPLIANCE"):
        raise ValueError("Invalid object lock mode")
    days = record["worm_retention_days"]
    if type(days) is not int or not 1 <= days <= 36500:
        raise ValueError("Invalid retention days")
    artifacts = record["artifacts_captured"]
    if not isinstance(artifacts, list) or len(artifacts) != len(STREAMS):
        raise ValueError("Invalid artifacts")
    seen = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != {"stream", "size_bytes", "sha256"}:
            raise ValueError("Invalid artifact fields")
        stream, size, digest = artifact["stream"], artifact["size_bytes"], artifact["sha256"]
        if not isinstance(stream, str) or stream not in STREAMS or stream in seen:
            raise ValueError("Invalid or duplicate artifact stream")
        if type(size) is not int or size < 0 or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid artifact size or SHA-256")
        seen.add(stream)
    return record


def _verify_artifacts(s3, bucket, record):
    for artifact in record["artifacts_captured"]:
        key = f"{PREFIX}/raw-streams/{record['sandbox_id']}/{artifact['stream']}.bin"
        response = s3.get_object(Bucket=bucket, Key=key)
        body = response["Body"]
        digest = hashlib.sha256()
        size = 0
        try:
            while True:
                chunk = body.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
        finally:
            body.close()
        if size != artifact["size_bytes"] or digest.hexdigest() != artifact["sha256"]:
            raise ValueError(f"Artifact verification failed: {artifact['stream']}")


def lambda_handler(event, context):
    bucket = os.environ["BUCKET_NAME"]
    table = os.environ["REPLAY_TABLE"]
    try:
        detail = event["detail"]
        event_bucket = detail["bucket"]["name"]
        key = detail["object"]["key"]
        version = detail["object"]["version-id"]
    except (KeyError, TypeError) as exc:
        raise ValueError("Invalid EventBridge detail") from exc
    if not bucket or event_bucket != bucket or not isinstance(key, str) or not RECEIPT_KEY.fullmatch(key):
        raise ValueError("Invalid bucket or receipt key")
    if not isinstance(version, str) or not version or version == "null":
        raise ValueError("A versioned receipt is required")
    s3 = boto3.client("s3")
    dynamodb = boto3.client("dynamodb")
    args = {"Bucket": bucket, "Key": key, "VersionId": version}
    head = s3.head_object(**args)
    if head.get("VersionId") != version:
        raise ValueError("Receipt version mismatch")
    try:
        server_time = _aware(parsedate_to_datetime(head["ResponseMetadata"]["HTTPHeaders"]["date"]))
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        raise ValueError("Missing or invalid S3 server date") from exc
    response = s3.get_object(**args)
    if response.get("VersionId") != version:
        response["Body"].close()
        raise ValueError("Receipt version mismatch")
    record = _validate_receipt(_read_body(response), key)
    retain_until = _aware(head.get("ObjectLockRetainUntilDate"))
    last_modified = _aware(head.get("LastModified"))
    if (head.get("ObjectLockMode") != record["worm_object_lock_mode"]
            or retain_until <= server_time
            # S3-compatible services can round these timestamps independently.
            or retain_until + timedelta(seconds=1) < last_modified + timedelta(days=record["worm_retention_days"])):
        raise ValueError("Receipt object lock does not meet retention requirements")
    _verify_artifacts(s3, bucket, record)
    tags = s3.get_object_tagging(**args)["TagSet"]
    tags = [tag for tag in tags if tag["Key"] != "verification_status"]
    tags.append({"Key": "verification_status", "Value": "VERIFIED"})
    try:
        dynamodb.put_item(
            TableName=table,
            Item={"session_id": {"S": record["session_id"]}},
            ConditionExpression="attribute_not_exists(session_id)",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            raise ValueError("Replay detected") from exc
        raise
    s3.put_object_tagging(**args, Tagging={"TagSet": tags})
    return {
        "status": "VERIFIED_AND_TAGGED",
        "session_id": record["session_id"],
        "s3_server_utc": server_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
