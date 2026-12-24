#!/usr/bin/env zsh
set -euo pipefail

OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
ENDPOINTS=(
  "s3.us-gov-west-1.amazonaws.com:443"
  "kms.us-gov-west-1.amazonaws.com:443"
  "sts.us-gov-west-1.amazonaws.com:443"
)
if [[ -n "${PQC_ENDPOINTS:-}" ]]; then
  ENDPOINTS=("${(@s:,:)PQC_ENDPOINTS}")
fi
CLOUDTRAIL_LOG=""

usage() {
  print -u2 "Usage: $0 [--cloudtrail /path/to/CloudTrail.json]"
  exit 64
}

while (( $# > 0)); do
  case "$1" in
    --cloudtrail)
      (( $# >= 2 )) || usage
      CLOUDTRAIL_LOG="$2"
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
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/pqc-probe.XXXXXX")"
trap 'rm -rf -- "$tmpdir"' EXIT HUP INT TERM

for target in "${ENDPOINTS[@]}"; do
  host="${target%:*}"
  port="${target##*:}"
  [[ -n "$host" && "$port" == <-> ]] || {
    print "FAIL ${target}: invalid endpoint"
    (( failures += 1 ))
    continue
  }

  default_log="$tmpdir/default-${failures}-${host//[^A-Za-z0-9]/_}.log"
  forced_log="$tmpdir/forced-${failures}-${host//[^A-Za-z0-9]/_}.log"

  set +e
  "$OPENSSL_BIN" s_client -connect "${host}:${port}" -servername "$host" \
    -tls1_3 -brief -verify_return_error -CApath /etc/ssl/certs \
    </dev/null >"$default_log" 2>&1
  default_rc=$?
  set -e

  set +e
  "$OPENSSL_BIN" s_client -connect "${host}:${port}" -servername "$host" \
    -tls1_3 -groups X25519MLKEM768 -brief -verify_return_error -CApath /etc/ssl/certs \
    </dev/null >"$forced_log" 2>&1
  forced_rc=$?
  set -e

  default_group="$(grep -Eio 'Negotiated TLS1\.3 group: [^[:space:],]+|Peer Temp Key: [^[:space:],]+' "$default_log" |
    tail -n1 | sed -E 's/.*: //' || true)"
  forced_group="$(grep -Eio 'Negotiated TLS1\.3 group: [^[:space:],]+|Peer Temp Key: [^[:space:],]+' "$forced_log" |
    tail -n1 | sed -E 's/.*: //' || true)"

  if (( forced_rc == 0 )) &&
     grep -qiE 'X25519MLKEM768|X25519MLKEM768@?' "$forced_log" &&
     grep -qviE 'alert|connection refused|timed out|verify error|handshake failure' "$forced_log"; then
    print "PASS ${target} default=${default_group:-UNKNOWN} forced=X25519MLKEM768 rc=${forced_rc}"
  else
    print "FAIL ${target} default=${default_group:-UNKNOWN} forced=${forced_group:-FAILED} rc=${forced_rc}"
    print -u2 "  Inspect $forced_log"
    (( failures += 1 ))
  fi
done

if [[ -n "$CLOUDTRAIL_LOG" ]]; then
  print "\n=== Optional CloudTrail TLS-Details Audit ==="
  [[ -f "$CLOUDTRAIL_LOG" ]] || {
    print -u2 "ERROR: CloudTrail log is not readable: $CLOUDTRAIL_LOG"
    exit 1
  }
  command -v jq >/dev/null 2>&1 || {
    print -u2 "ERROR: jq is required for CloudTrail audit"
    exit 1
  }

  report="$(mktemp "${TMPDIR:-/tmp}/pqc-cloudtrail.XXXXXX.json")"
  trap 'rm -rf -- "$tmpdir"; rm -f -- "$report"' EXIT HUP INT TERM

  jq -s '
    def records:
      if type == "array" then .[][]
      elif type == "object" and has("Records") then .Records[]
      else empty
      end;
    [records
      | select(.tlsDetails != null)
      | {
          eventTime,
          awsRegion,
          eventSource,
          eventName,
          tlsVersion: (.tlsDetails.tlsVersion // "unknown"),
          cipherSuite: (.tlsDetails.cipherSuite // "unknown"),
          keyExchangeAlgorithm: (.tlsDetails.keyExchangeAlgorithm // "unknown"),
          sourceIPAddress
        }
    ] as $rows
    | {
        tlsDetailRecords: ($rows | length),
        explicitClassical:
          [$rows[] | select(.keyExchangeAlgorithm != "unknown"
                           and (.keyExchangeAlgorithm | test("MLKEM|HYBRID"; "i") | not))],
        unknownKeyExchange:
          [$rows[] | select(.keyExchangeAlgorithm == "unknown")],
        explicitPq:
          [$rows[] | select(.keyExchangeAlgorithm | test("MLKEM|HYBRID"; "i"))]
      }
  ' "$CLOUDTRAIL_LOG" >"$report"

  jq '.explicitClassical' "$report"
  explicit="$(( $(jq '.explicitClassical|length' "$report") ))"
  unknown="$(( $(jq '.unknownKeyExchange|length' "$report") ))"
  pq="$(( $(jq '.explicitPq|length' "$report") ))"
  print "Coverage: explicit_pq=${pq} explicit_classical=${explicit} unknown_or_missing=${unknown}"
  if (( explicit > 0 || unknown > 0 )); then
    print -u2 "FAIL: CloudTrail evidence is not fully post-quantum-hybrid or key exchange coverage is missing."
    cloudtrail_failures=1
  else
    print "PASS: every observed CloudTrail TLS-details record explicitly names a hybrid/PQ key exchange."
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
