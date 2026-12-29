#!/usr/bin/env zsh
setopt errexit nounset pipefail

# SMOKE_MODE=localstack: WORM_BUCKET and an exact loopback AWS_ENDPOINT_URL.
# SMOKE_MODE=aws: WORM_BUCKET, AWS_REGION, AWS_ACCOUNT_ID, AWS_PARTITION,
# STS session credentials, ACK_NONPRODUCTION=<account>, ACK_RETENTION_RISK=I_UNDERSTAND.
# Requires AWS CLI v2 and rfc8785==0.1.4. This test creates retained versions
# and a persistent verifier replay claim.
MODE="${SMOKE_MODE:-}"
REGION="${AWS_REGION:-}"
BUCKET="${WORM_BUCKET:-}"
WORM_LOCK_MODE="${WORM_LOCK_MODE:-GOVERNANCE}"
WORM_RETENTION_DAYS="${WORM_RETENTION_DAYS:-1}"
VERIFIER_FN="${VERIFIER_FN:-ctrl-sbx-03-jcs-worm-verifier}"
EXPECTED_ACCOUNT="${AWS_ACCOUNT_ID:-}"
EXPECTED_PARTITION="${AWS_PARTITION:-}"
ENDPOINT="${AWS_ENDPOINT_URL:-}"
ACCESS_KEY="${AWS_ACCESS_KEY_ID:-}"
SECRET_KEY="${AWS_SECRET_ACCESS_KEY:-}"
SESSION_TOKEN="${AWS_SESSION_TOKEN:-}"

fail() { print -u2 -- "ERROR: $*"; exit 1; }
[[ -n "$BUCKET" ]] || fail "WORM_BUCKET must be explicitly set"
[[ "$BUCKET" =~ '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$' ]] || fail "WORM_BUCKET must be a bucket name, not an ARN"
[[ "$WORM_LOCK_MODE" == GOVERNANCE || "$WORM_LOCK_MODE" == COMPLIANCE ]] || fail "invalid WORM_LOCK_MODE"
[[ "$WORM_RETENTION_DAYS" =~ '^[1-9][0-9]{0,4}$' ]] && (( WORM_RETENTION_DAYS <= 36500 )) ||
  fail "WORM_RETENTION_DAYS must be an integer from 1 to 36500"

case "$MODE" in
  localstack)
    [[ "$ENDPOINT" == http://localhost:4566 || "$ENDPOINT" == http://127.0.0.1:4566 ]] ||
      fail "localstack requires an exact loopback AWS_ENDPOINT_URL on port 4566"
    REGION="${REGION:-us-west-2}"
    ACCESS_KEY=test SECRET_KEY=test SESSION_TOKEN=""
    ;;
  aws)
    [[ "$EXPECTED_ACCOUNT" =~ '^[0-9]{12}$' ]] || fail "AWS_ACCOUNT_ID must be a 12-digit account"
    [[ "$EXPECTED_PARTITION" == aws || "$EXPECTED_PARTITION" == aws-us-gov || "$EXPECTED_PARTITION" == aws-cn ]] ||
      fail "AWS_PARTITION must be aws, aws-us-gov, or aws-cn"
    [[ -n "$REGION" ]] || fail "AWS_REGION must be explicitly set"
    [[ -n "$ACCESS_KEY" && -n "$SECRET_KEY" && -n "$SESSION_TOKEN" ]] || fail "STS session credentials are required"
    [[ "${ACK_NONPRODUCTION:-}" == "$EXPECTED_ACCOUNT" ]] || fail "ACK_NONPRODUCTION must equal AWS_ACCOUNT_ID"
    [[ "${ACK_RETENTION_RISK:-}" == I_UNDERSTAND ]] || fail "ACK_RETENTION_RISK=I_UNDERSTAND is required"
    # Inspect both selected and default files: endpoint settings are rejected, not silently ignored.
    python3 - <<'PY' || exit 1
import configparser, os, re, sys
from pathlib import Path

if any(k.startswith("AWS_ENDPOINT_URL") and v for k, v in os.environ.items()):
    sys.exit("ERROR: custom AWS endpoints are forbidden in aws mode")
paths = {Path.home() / ".aws" / name for name in ("config", "credentials")}
paths.update(Path(os.environ[k]).expanduser() for k in ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE") if os.environ.get(k))
for path in paths:
    try:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        parser = configparser.RawConfigParser(strict=True)
        parser.read_string(text)
        if re.search(r"(?im)^\s*endpoint_url\s*[:=]", text):
            sys.exit(f"ERROR: custom endpoint in AWS configuration: {path}")
    except (OSError, UnicodeError, configparser.Error) as exc:
        sys.exit(f"ERROR: cannot safely inspect AWS configuration {path}: {exc}")
PY
    ;;
  *) fail "SMOKE_MODE must explicitly be localstack or aws" ;;
esac
[[ "$REGION" =~ '^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$' ]] || fail "invalid AWS region"
[[ "$VERIFIER_FN" =~ '^[a-zA-Z0-9_-]+$' ]] || fail "VERIFIER_FN must be a function name in the approved account"

# Do not allow profiles, credential providers, service endpoints or CLI settings
# inherited from the caller to influence any subprocess.
for AWS_VAR in ${(k)parameters}; do
  [[ "$AWS_VAR" == AWS_* ]] && unset "$AWS_VAR"
done
export AWS_ACCESS_KEY_ID="$ACCESS_KEY" AWS_SECRET_ACCESS_KEY="$SECRET_KEY"
if [[ "$MODE" == aws ]]; then export AWS_SESSION_TOKEN="$SESSION_TOKEN"; fi
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
export AWS_EC2_METADATA_DISABLED=true AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true AWS_PAGER=""
AWS_ARGS=(--region "$REGION" --no-cli-pager)
S3_ARGS=()
if [[ "$MODE" == aws ]]; then S3_ARGS+=(--expected-bucket-owner "$EXPECTED_ACCOUNT"); fi
if [[ "$MODE" == localstack ]]; then AWS_ARGS+=(--endpoint-url "$ENDPOINT"); fi

python3 - <<'PY' || exit 1
import importlib.metadata, sys
try:
    import rfc8785
    if importlib.metadata.version("rfc8785") != "0.1.4":
        raise ValueError("wrong version")
except (ImportError, importlib.metadata.PackageNotFoundError, ValueError):
    sys.exit("ERROR: install rfc8785==0.1.4 before running this test")
PY

RUN_SUFFIX="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
SANDBOX_ID="sbx-eval-$(date -u +%Y%m%d)-${RUN_SUFFIX}"
SESSION_ID="sess-$(python3 -c 'import uuid; print(uuid.uuid4())')"
YYYY="$(date -u +%Y)"
MM="$(date -u +%m)"
JCS_KEY="sk-asset/ve-case/sandbox-telemetry/${YYYY}/${MM}/${SANDBOX_ID}.jcs.json"
REPLAY_KEY="sk-asset/ve-case/sandbox-telemetry/${YYYY}/${MM}/${SANDBOX_ID}-replay.jcs.json"

WORK_PREFIX="./.sbx-worm-smoke-${RUN_SUFFIX}"
WORK_FILES=()
for STREAM_NAME in local_file_access_ebpf volatile_process_net_state cloudtrail_pqc_kex_events; do
  WORK_FILES+=("${WORK_PREFIX}-${STREAM_NAME}.bin")
done
TMP_JCS="${WORK_PREFIX}-receipt.jcs.json"
LAMBDA_OUT_1="${WORK_PREFIX}-lambda-1.json"
LAMBDA_OUT_2="${WORK_PREFIX}-lambda-2.json"
WORK_FILES+=("$TMP_JCS" "$LAMBDA_OUT_1" "$LAMBDA_OUT_2")
python3 - "${WORK_FILES[@]}" <<'PY'
import os, sys
created = []
try:
    for path in sys.argv[1:]:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        created.append(path)
        os.close(fd)
except OSError:
    for path in created:
        os.unlink(path)
    raise
PY
trap 'rm -f -- "${WORK_FILES[@]}"' EXIT

print "=== 1. VERIFY ACTIVE AWS IDENTITY ($REGION) ==="
CALLER_JSON="$(aws sts get-caller-identity "${AWS_ARGS[@]}" --output json)"
ACCOUNT_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["Account"])' "$CALLER_JSON")"
PARTITION="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["Arn"].split(":")[1])' "$CALLER_JSON")"
PRINCIPAL_ARN="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["Arn"])' "$CALLER_JSON")"
python3 - "$CALLER_JSON" <<'PY'
import json, re, sys
identity = json.loads(sys.argv[1])
account, arn = identity["Account"], identity["Arn"]
parts = arn.split(":", 5)
if not re.fullmatch(r"\d{12}", account) or len(parts) != 6 or parts[0] != "arn" or not parts[1] or parts[4] != account or not parts[5]:
    sys.exit("ERROR: invalid STS caller identity")
PY
if [[ "$MODE" == aws ]]; then
  [[ "$ACCOUNT_ID" == "$EXPECTED_ACCOUNT" && "$PARTITION" == "$EXPECTED_PARTITION" ]] ||
    fail "STS account or partition does not match the explicitly approved target"
else
  [[ "$ACCOUNT_ID" == 000000000000 && "$PARTITION" == aws ]] ||
    fail "LocalStack identity must be account 000000000000 in partition aws"
fi
print "IDENTITY_OK: account=$ACCOUNT_ID partition=$PARTITION region=$REGION"
print "RETENTION_WARNING: objects may remain locked and the verifier replay claim persists."

print "=== 2. GENERATE & UPLOAD RAW BINARY STREAMS WITH SHA-256 PARITY ==="
STREAMS=(
  "local_file_access_ebpf"
  "volatile_process_net_state"
  "cloudtrail_pqc_kex_events"
)

MANIFEST_META_JSON="$(python3 - "$WORK_PREFIX" "${STREAMS[@]}" <<'PY'
import hashlib, json, os, sys

prefix = sys.argv[1]
streams = sys.argv[2:]
artifacts = []

for idx, name in enumerate(streams, start=1):
    payload = f"CTRL-SBX-BOD2604-2026-12|stream={name}|seq={idx}|".encode("utf-8") * 64
    bin_path = f"{prefix}-{name}.bin"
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
    "${S3_ARGS[@]}" \
    --bucket "$BUCKET" \
    --key "$RAW_KEY" \
    --body "${WORK_PREFIX}-${STREAM_NAME}.bin" \
    --checksum-algorithm SHA256 \
    --content-type "application/octet-stream" >/dev/null
  RAW_HEAD="$(aws s3api head-object "${AWS_ARGS[@]}" "${S3_ARGS[@]}" --bucket "$BUCKET" --key "$RAW_KEY" --checksum-mode ENABLED --output json)"
  python3 - "$RAW_HEAD" "${WORK_PREFIX}-${STREAM_NAME}.bin" <<'PY'
import base64, hashlib, json, sys
head = json.loads(sys.argv[1])
with open(sys.argv[2], "rb") as stream:
    expected = hashlib.sha256(stream.read()).digest()
if base64.b64decode(head["ChecksumSHA256"], validate=True) != expected:
    sys.exit("ERROR: raw stream checksum mismatch")
PY
  print "RAW_STREAM_PARITY_OK: $RAW_KEY"
done

print "=== 3. GENERATE CANONICAL RFC 8785 JCS RECEIPT ==="
LOCAL_SHA256="$(python3 - "$TMP_JCS" "$PRINCIPAL_ARN" "$SANDBOX_ID" "$SESSION_ID" "$WORM_LOCK_MODE" "$WORM_RETENTION_DAYS" "$MANIFEST_META_JSON" <<'PY'
import hashlib, json, sys
from datetime import datetime, timezone
import rfc8785

out_path, principal_arn, sandbox_id, session_id, lock_mode, retention_days, artifacts_json = sys.argv[1:8]
now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

record = {
    "schema_version": "1.0.0",
    "control_id": "CTRL-SBX-BOD2604-2026-12",
    "baseline_ref": "TFG-ADDEWA-FED-2026-Q4-ARCHIVE",
    "sandbox_id": sandbox_id,
    "session_id": session_id,
    "principal_arn": principal_arn,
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

canonical = rfc8785.dumps(record)
with open(out_path, "wb") as fh:
    fh.write(canonical)

print(hashlib.sha256(canonical).hexdigest())
PY
)"
print "LOCAL_JCS_SHA256: $LOCAL_SHA256"

print "=== 4. UPLOAD JCS RECEIPT & VERIFY S3 HEAD-OBJECT PARITY + LOCK ==="
PUT_OUT="$(aws s3api put-object \
  "${AWS_ARGS[@]}" \
  "${S3_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$JCS_KEY" \
  --body "$TMP_JCS" \
  --checksum-algorithm SHA256 \
  --content-type "application/json" \
  --output json)"

VERSION_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["VersionId"])' "$PUT_OUT")"
[[ -n "$VERSION_ID" && "$VERSION_ID" != null && "$VERSION_ID" != None ]] || fail "receipt version ID missing"

HEAD_OUT="$(aws s3api head-object \
  "${AWS_ARGS[@]}" \
  "${S3_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$JCS_KEY" \
  --version-id "$VERSION_ID" \
  --checksum-mode ENABLED \
  --output json)"

python3 - "$HEAD_OUT" "$LOCAL_SHA256" "$WORM_LOCK_MODE" "$VERSION_ID" "$WORM_RETENTION_DAYS" <<'PY'
import base64, json, sys
from datetime import datetime, timedelta, timezone
head = json.loads(sys.argv[1])
local_sha = sys.argv[2]
expected_mode = sys.argv[3]
remote_sha = base64.b64decode(head["ChecksumSHA256"], validate=True).hex()
if remote_sha != local_sha or head.get("VersionId") != sys.argv[4] or head.get("ObjectLockMode") != expected_mode:
    sys.exit("ERROR: receipt checksum, version, or lock mode mismatch")
retain = datetime.fromisoformat(head["ObjectLockRetainUntilDate"].replace("Z", "+00:00"))
if retain.tzinfo is None or retain < datetime.now(timezone.utc) + timedelta(days=int(sys.argv[5]), minutes=-5):
    sys.exit("ERROR: receipt retention is missing or shorter than expected")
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
if meta.get("StatusCode") != 200 or "FunctionError" in meta or body.get("status") != "VERIFIED_AND_TAGGED" or body.get("session_id") != expected_sess or not body.get("s3_server_utc"):
    sys.exit(f"ERROR: verifier failed or returned unexpected output: {body}")
print(f"VERIFIER_OK: status={body['status']} session_id={body['session_id']} s3_server_utc={body['s3_server_utc']}")
PY

print "=== 6. NEGATIVE REPLAY TEST: RE-SUBMIT SAME SESSION_ID & ASSERT REJECTION ==="
REPLAY_PUT="$(aws s3api put-object \
  "${AWS_ARGS[@]}" \
  "${S3_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$REPLAY_KEY" \
  --body "$TMP_JCS" \
  --checksum-algorithm SHA256 \
  --content-type "application/json" \
  --output json)"
REPLAY_VID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["VersionId"])' "$REPLAY_PUT")"
[[ -n "$REPLAY_VID" && "$REPLAY_VID" != null && "$REPLAY_VID" != None ]] || fail "replay version ID missing"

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
if meta.get("StatusCode") != 200 or "FunctionError" not in meta or "Replay detected" not in json.dumps(body):
    sys.exit(f"ERROR: expected replay rejection, got: {body}")
print("REPLAY_BLOCKED_OK: Duplicate session_id rejected by DynamoDB conditional lock.")
PY

print "=== 7. NEGATIVE WORM TEST: CHECK VERSIONED DELETE IS DENIED ==="
DEL_ERR="$(aws s3api delete-object \
  "${AWS_ARGS[@]}" \
  "${S3_ARGS[@]}" \
  --bucket "$BUCKET" \
  --key "$JCS_KEY" \
  --version-id "$VERSION_ID" 2>&1)" && {
  print "ERROR: Object Lock failed — locked version was deleted!" >&2
  exit 1
}
print -r -- "$DEL_ERR" | grep -Eq 'An error occurred \(AccessDenied\)' || {
  print "ERROR: delete failed for unexpected reason: $DEL_ERR" >&2
  exit 1
}
print "DELETE_DENIED_OK: AccessDenied observed; IAM or bucket policy may also cause this denial, so it does not independently prove Object Lock enforcement."

print "=== CHECKS PASSED; DELETE ENFORCEMENT INCONCLUSIVE WITHOUT INDEPENDENT DELETE AUTHORIZATION ==="
