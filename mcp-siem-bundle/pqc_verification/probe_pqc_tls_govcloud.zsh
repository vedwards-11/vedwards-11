#!/usr/bin/env zsh
set -euo pipefail

OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
PYTHON_BIN="${PQC_PYTHON:-python3}"
TLS_TIMEOUT="${PQC_TLS_TIMEOUT_SECONDS:-30}"
if [[ "$TLS_TIMEOUT" != <-> ]] || (( TLS_TIMEOUT < 1 || TLS_TIMEOUT > 300 )); then
  print -u2 "ERROR: PQC_TLS_TIMEOUT_SECONDS must be an integer from 1 to 300"
  exit 64
fi
ENDPOINTS=(
  "s3.us-gov-west-1.amazonaws.com:443"
  "kms.us-gov-west-1.amazonaws.com:443"
  "sts.us-gov-west-1.amazonaws.com:443"
)
if [[ -n "${PQC_ENDPOINTS:-}" ]]; then
  ENDPOINTS=("${(@s:,:)PQC_ENDPOINTS}")
fi
CLOUDTRAIL_LOG=""
CLOUDTRAIL_START=""
CLOUDTRAIL_END=""

usage() {
  print -u2 "Usage: $0 [--cloudtrail /path/to/CloudTrail.json --start-utc ISO8601 --end-utc ISO8601]"
  exit 64
}

while (( $# > 0)); do
  case "$1" in
    --cloudtrail)
      (( $# >= 2 )) || usage
      CLOUDTRAIL_LOG="$2"
      shift 2
      ;;
    --start-utc)
      (( $# >= 2 )) || usage
      CLOUDTRAIL_START="$2"
      shift 2
      ;;
    --end-utc)
      (( $# >= 2 )) || usage
      CLOUDTRAIL_END="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      print -u2 "Unknown argument: $1"
      usage
      ;;
  esac
done

command -v "$OPENSSL_BIN" >/dev/null 2>&1 || {
  print -u2 "ERROR: OpenSSL executable not found: $OPENSSL_BIN"
  exit 1
}
command -v "$PYTHON_BIN" >/dev/null 2>&1 || {
  print -u2 "ERROR: Python executable not found: $PYTHON_BIN"
  exit 1
}

ver_line="$("$OPENSSL_BIN" version)"
ver="$(print -r -- "$ver_line" | awk '{print $2}')"
major="${ver%%.*}"
rest="${ver#*.}"
minor="${rest%%.*}"
patch="${rest#*.}"
patch="${patch%%[-+]*}"
if [[ "$major" != <-> || "$minor" != <-> || "$patch" != <-> ]]; then
  print -u2 "ERROR: cannot parse OpenSSL version: $ver_line"
  exit 1
fi
if (( major < 3 || (major == 3 && minor < 5) )); then
  print -u2 "ERROR: OpenSSL 3.5.0+ is required; found $ver_line"
  exit 1
fi

groups="$("$OPENSSL_BIN" list -tls-groups -tls1_3 2>/dev/null)"
if ! print -r -- "$groups" | grep -qiE '(^|[^A-Za-z0-9])X25519MLKEM768([^A-Za-z0-9]|$)'; then
  print -u2 "ERROR: local OpenSSL does not expose X25519MLKEM768"
  exit 1
fi

print "=== Local OpenSSL Capability ==="
print "PASS: $ver_line exposes X25519MLKEM768"

failures=0
cloudtrail_failures=0
print "\n=== Endpoint Default/Forced Probes ==="
if [[ -n "${PQC_PROBE_LOG_DIR:-}" ]]; then
  logdir="${PQC_PROBE_LOG_DIR:A}"
  [[ -d "$logdir" && -w "$logdir" ]] || {
    print -u2 "ERROR: PQC_PROBE_LOG_DIR must be an existing writable directory"
    exit 1
  }
else
  logdir="$(mktemp -d "${PWD:A}/pqc-probe.XXXXXX")"
fi
print "TLS transcripts retained in: $logdir"

tls_args=(-tls1_3 -brief -verify_return_error)
if [[ -n "${PQC_CA_FILE:-}" ]]; then
  [[ -r "$PQC_CA_FILE" ]] || {
    print -u2 "ERROR: PQC_CA_FILE is not readable"
    exit 1
  }
  tls_args+=(-CAfile "$PQC_CA_FILE")
fi
if [[ -n "${PQC_CA_DIR:-}" ]]; then
  [[ -d "$PQC_CA_DIR" ]] || {
    print -u2 "ERROR: PQC_CA_DIR is not a directory"
    exit 1
  }
  tls_args+=(-CApath "$PQC_CA_DIR")
fi

for target in "${ENDPOINTS[@]}"; do
  host="${target%:*}"
  port="${target##*:}"
  [[ -n "$host" && "$port" == <-> ]] || {
    print "FAIL ${target}: invalid endpoint"
    (( failures += 1 ))
    continue
  }

  safe_host="${host//[^A-Za-z0-9]/_}"
  default_log="$logdir/default-${safe_host}-${port}.log"
  forced_log="$logdir/forced-${safe_host}-${port}.log"
  if [[ -e "$default_log" || -e "$forced_log" ]]; then
    print -u2 "ERROR: refusing to overwrite probe logs for ${target}"
    exit 1
  fi

  set +e
  "$PYTHON_BIN" "${0:A:h}/run_pqc_tls_command.py" "$TLS_TIMEOUT" "$default_log" -- \
    "$OPENSSL_BIN" s_client -connect "${host}:${port}" -servername "$host" \
    "${tls_args[@]}" -verify_hostname "$host" \
    </dev/null
  default_rc=$?
  set -e

  set +e
  "$PYTHON_BIN" "${0:A:h}/run_pqc_tls_command.py" "$TLS_TIMEOUT" "$forced_log" -- \
    "$OPENSSL_BIN" s_client -connect "${host}:${port}" -servername "$host" \
    "${tls_args[@]}" -verify_hostname "$host" -groups X25519MLKEM768 \
    </dev/null
  forced_rc=$?
  set -e

  default_group="$(grep -Eio 'Negotiated TLS1\.3 group: [^[:space:],]+' "$default_log" |
    tail -n1 | sed -E 's/.*: //' || true)"
  forced_group="$(grep -Eio 'Negotiated TLS1\.3 group: [^[:space:],]+' "$forced_log" |
    tail -n1 | sed -E 's/.*: //' || true)"
  default_rc_summary="rc=${default_rc}"
  forced_rc_summary="rc=${forced_rc}"
  if (( default_rc == 124 )); then
    default_rc_summary="TIMEOUT(rc=124)"
  fi
  if (( forced_rc == 124 )); then
    forced_rc_summary="TIMEOUT(rc=124)"
  fi

  if (( forced_rc == 0 && default_rc == 0 )) &&
     [[ "${(L)forced_group}" == "x25519mlkem768" ]] &&
     [[ "${(L)default_group}" == "x25519mlkem768" ]] &&
     grep -q 'Verification: OK' "$forced_log" &&
     grep -q 'Verification: OK' "$default_log"; then
    print "PASS ${target} default=${default_group} forced=${forced_group} certificate=verified"
  else
    print "FAIL ${target} default=${default_group:-UNKNOWN}(${default_rc_summary}) forced=${forced_group:-FAILED}(${forced_rc_summary})"
    print -u2 "  Inspect $default_log and $forced_log"
    (( failures += 1 ))
  fi
done

if [[ -n "$CLOUDTRAIL_LOG" ]]; then
  print "\n=== Optional CloudTrail TLS-Details Audit ==="
  [[ -f "$CLOUDTRAIL_LOG" ]] || {
    print -u2 "ERROR: CloudTrail log is not readable: $CLOUDTRAIL_LOG"
    exit 1
  }
  if [[ -z "$CLOUDTRAIL_START" || -z "$CLOUDTRAIL_END" ]]; then
    print -u2 "ERROR: CloudTrail audit requires explicit --start-utc and --end-utc"
    exit 1
  fi
  audit_script="${0:A:h}/../../compliance/audit_pqc_cloudtrail.py"
  if ! python3 "$audit_script" "$CLOUDTRAIL_LOG" --start-utc "$CLOUDTRAIL_START" \
      --end-utc "$CLOUDTRAIL_END"; then
    cloudtrail_failures=1
  fi
fi

if (( failures > 0 )); then
  print -u2 "RESULT: $failures forced-hybrid endpoint failure(s)"
  exit 2
fi
if (( cloudtrail_failures > 0)); then
  print -u2 "RESULT: CloudTrail key-exchange audit failed"
  exit 3
fi
print "RESULT: all endpoint forced-hybrid probes passed"
