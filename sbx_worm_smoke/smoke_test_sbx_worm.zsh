#!/usr/bin/env zsh
setopt errexit nounset pipefail

PROFILE="${AWS_PROFILE:-default}"
REGION="${AWS_REGION:-us-west-2}"
BUCKET="${WORM_BUCKET:-ve-worm-bucket-sk-asset-free-tier}"
WORM_LOCK_MODE="${WORM_LOCK_MODE:-GOVERNANCE}"
WORM_RETENTION_DAYS="${WORM_RETENTION_DAYS:-1}"
VERIFIER_FN="${VERIFIER_FN:-ctrl-sbx-03-jcs-worm-verifier}"

AWS_ARGS=(--profile "$PROFILE" --region "$REGION")
if [[ -n "${AWS_ENDPOINT_URL:-}" ]]; then
  AWS_ARGS+=(--endpoint-url "$AWS_ENDPOINT_URL")
fi

RUN_SUFFIX="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:8])')"
SANDBOX_ID="sbx-eval-$(date -u +%Y%m%d)-${RUN_SUFFIX}"
SESSION_ID="sess-$(python3 -c 'import uuid; print(uuid.uuid4())')"
YYYY="$(date -u +%Y)"
MM="$(date -u +%m)"
JCS_KEY="sk-asset/ve-case/sandbox-telemetry/${YYYY}/${MM}/${SANDBOX_ID}.jcs.json"
REPLAY_KEY="sk-asset/ve-case/sandbox-telemetry/${YYYY}/${MM}/${SANDBOX_ID}-replay.jcs.json"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

print "=== 1. VERIFY ACTIVE AWS IDENTITY ($REGION) ==="
CALLER_JSON="$(aws sts get-caller-identity "${AWS_ARGS[@]}" --output json)"
ACCOUNT_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["Account"])' "$CALLER_JSON")"
PARTITION="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["Arn"].split(":")[1])' "$CALLER_JSON")"
print "IDENTITY_OK: account=$ACCOUNT_ID partition=$PARTITION region=$REGION"

print "=== 2. GENERATE & UPLOAD RAW BINARY STREAMS WITH SHA-256 PARITY ==="
STREAMS=(
  "local_file_access_ebpf"
  "volatile_process_net_state"
  "cloudtrail_pqc_kex_events"
)

MANIFEST_META_JSON="$(python3 - "$TMP_DIR" "${STREAMS[@]}" <<'PY'
import hashlib, json, os, sys

tmp_dir = sys.argv[1]
streams = sys.argv[2:]
artifacts = []

for idx, name in enumerate(streams, start=1):
    payload = f"CTRL-SBX-BOD2604-2026-12|stream={name}|seq={idx}|".encode("utf-8") * 64
    bin_path = os.path.join(tmp_dir, f"{name}.bin")
    with open(bin_path, "wb") as fh:
        fh.write(payload)
    artifacts.append({
        "stream": name,
        "size_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest()
    })

print(json.dumps(artifacts))
PY
)"

for STREAM_NAME in "${STREAMS[@]}"; do
  RAW_KEY="sk-asset/ve-case/raw-streams/${SANDBOX_ID}/${STREAM_NAME}.bin"
  aws s3api put-object \
    "${AWS_ARGS[@]}" \
    --bucket "$BUCKET" \
    --key "$RAW_KEY" \
    --body "${TMP_DIR}/${STREAM_NAME}.bin" \
    --checksum-algorithm SHA256 \
    --content-type "application/octet-stream" >/dev/null
  print "RAW_STREAM_UPLOADED: $RAW_KEY"
done

print "=== 3. GENERATE CANONICAL RFC 8785 JCS RECEIPT (NO FLOATS, SORTED KEYS) ==="
TMP_JCS="${TMP_DIR}/receipt.jcs.json"
LOCAL_SHA256="$(python3 - "$TMP_JCS" "$ACCOUNT_ID" "$PARTITION" "$SANDBOX_ID" "$SESSION_ID" "$WORM_LOCK_MODE" "$WORM_RETENTION_DAYS" "$MANIFEST_META_JSON" <<'PY'
import hashlib, json, sys
from datetime import datetime, timezone

out_path, account_id, partition, sandbox_id, session_id, lock_mode, retention_days, artifacts_json = sys.argv[1:9]
now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

record = {
    "schema_version": "1.0.0",
    "control_id": "CTRL-SBX-BOD2604-2026-12",
    "baseline_ref": "TFG-ADDEWA-FED-2026-Q4-ARCHIVE",
    "sandbox_id": sandbox_id,
    "session_id": session_id,
    "principal_arn": f"arn:{partition}:iam::{account_id}:role/eval-sandbox-ephemeral",
    "compute_resource_arn": "",
    "private_ip_rfc1918": "10.240.18.42",
    "private_ip_rfc4193": "fd12:3456:789a:1::42",
    "session_start_utc": now_utc,
    "pre_teardown_capture_utc": now_utc,
    "teardown_authorized": True,
    "pqc_work_allowlist_tag": "PQC-X25519MLKEM768-AUDIT",
    "sigma_cisa_20261215_alerts": 0,
    "fega_gate_action": "ALLOW",
    "artifacts_captured": json.loads(artifacts_json),
    "worm_object_lock_mode": lock_mode,
    "worm_retention_days": int(retention_days)
}

canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
with open(out_path, "wb") as fh:
    fh.write(canonical)

print(hashlib.sha256(canonical).hexdigest())
PY
)"
print "LOCAL_JCS_SHA256: $LOCAL_SHA256"

print "=== 4. UPLOAD JCS RECEIPT & VERIFY S3 HEAD-OBJECT PARITY + LOCK ==="
PUT_OUT="$(aws s3api put-object \
  "${AWS_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$JCS_KEY" \
  --body "$TMP_JCS" \
  --checksum-algorithm SHA256 \
  --content-type "application/json" \
  --output json)"

VERSION_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["VersionId"])' "$PUT_OUT")"

HEAD_OUT="$(aws s3api head-object \
  "${AWS_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$JCS_KEY" \
  --version-id "$VERSION_ID" \
  --checksum-mode ENABLED \
  --output json)"

python3 - "$HEAD_OUT" "$LOCAL_SHA256" "$WORM_LOCK_MODE" <<'PY'
import base64, json, sys
head = json.loads(sys.argv[1])
local_sha = sys.argv[2]
expected_mode = sys.argv[3]
remote_sha = base64.b64decode(head["ChecksumSHA256"]).hex()
assert remote_sha == local_sha, f"SHA-256 mismatch: {remote_sha} != {local_sha}"
assert head.get("ObjectLockMode") == expected_mode, f"ObjectLockMode mismatch: {head.get('ObjectLockMode')} != {expected_mode}"
assert head.get("ObjectLockRetainUntilDate"), f"Missing ObjectLockRetainUntilDate: {head}"
print(f"PARITY_AND_LOCK_OK: sha256={remote_sha} mode={head['ObjectLockMode']} retain_until={head['ObjectLockRetainUntilDate']}")
PY

print "=== 5. INVOKE OUT-OF-BAND LAMBDA VERIFIER & CLAIM SESSION_ID ==="
EVENT_PAYLOAD="$(python3 - "$BUCKET" "$JCS_KEY" "$VERSION_ID" <<'PY'
import json, sys
bucket, key, vid = sys.argv[1:4]
print(json.dumps({
    "detail": {
        "bucket": {"name": bucket},
        "object": {"key": key, "version-id": vid}
    }
}))
PY
)"

LAMBDA_OUT_1="${TMP_DIR}/lambda_out_1.json"
INVOKE_META_1="$(aws lambda invoke \
  "${AWS_ARGS[@]}" \
  --function-name "$VERIFIER_FN" \
  --cli-binary-format raw-in-base64-out \
  --payload "$EVENT_PAYLOAD" \
  "$LAMBDA_OUT_1" \
  --output json)"

python3 - "$INVOKE_META_1" "$LAMBDA_OUT_1" "$SESSION_ID" <<'PY'
import json, sys
meta = json.loads(sys.argv[1])
body = json.load(open(sys.argv[2]))
expected_sess = sys.argv[3]
assert "FunctionError" not in meta, f"Verifier failed unexpectedly: {body}"
assert body.get("status") == "VERIFIED_AND_TAGGED", f"Unexpected status: {body}"
assert body.get("session_id") == expected_sess, f"Session mismatch: {body}"
print(f"VERIFIER_OK: status={body['status']} session_id={body['session_id']} s3_server_utc={body['s3_server_utc']}")
PY

print "=== 6. NEGATIVE REPLAY TEST: RE-SUBMIT SAME SESSION_ID & ASSERT REJECTION ==="
REPLAY_PUT="$(aws s3api put-object \
  "${AWS_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$REPLAY_KEY" \
  --body "$TMP_JCS" \
  --checksum-algorithm SHA256 \
  --content-type "application/json" \
  --output json)"
REPLAY_VID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["VersionId"])' "$REPLAY_PUT")"

REPLAY_EVENT="$(python3 - "$BUCKET" "$REPLAY_KEY" "$REPLAY_VID" <<'PY'
import json, sys
bucket, key, vid = sys.argv[1:4]
print(json.dumps({
    "detail": {
        "bucket": {"name": bucket},
        "object": {"key": key, "version-id": vid}
    }
}))
PY
)"

LAMBDA_OUT_2="${TMP_DIR}/lambda_out_2.json"
INVOKE_META_2="$(aws lambda invoke \
  "${AWS_ARGS[@]}" \
  --function-name "$VERIFIER_FN" \
  --cli-binary-format raw-in-base64-out \
  --payload "$REPLAY_EVENT" \
  "$LAMBDA_OUT_2" \
  --output json)"

python3 - "$INVOKE_META_2" "$LAMBDA_OUT_2" <<'PY'
import json, sys
meta = json.loads(sys.argv[1])
body = json.load(open(sys.argv[2]))
assert "FunctionError" in meta, f"Replay attack succeeded unexpectedly: {body}"
assert "Replay detected" in json.dumps(body), f"Expected 'Replay detected' error, got: {body}"
print("REPLAY_BLOCKED_OK: Duplicate session_id rejected by DynamoDB conditional lock.")
PY

print "=== 7. NEGATIVE WORM TEST: CONFIRM VERSIONED DELETE IS BLOCKED ==="
DEL_ERR="$(aws s3api delete-object \
  "${AWS_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$JCS_KEY" \
  --version-id "$VERSION_ID" 2>&1)" && {
  print "ERROR: Object Lock failed — locked version was deleted!" >&2
  exit 1
}
print "$DEL_ERR" | grep -Eq "AccessDenied|InvalidRequest" || {
  print "ERROR: delete failed for unexpected reason: $DEL_ERR" >&2
  exit 1
}
print "WORM_IMMUTABILITY_OK: Versioned DELETE explicitly rejected by S3 Object Lock."

print "=== ALL SBX-02 / SBX-03 HARDENING & REPLAY SMOKE TESTS PASSED ==="
