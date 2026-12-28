#!/usr/bin/env zsh
set -euo pipefail
umask 077

ROOT="${0:A:h}"
COMPLIANCE="$ROOT/compliance"
PQC_DIR="$ROOT/mcp-siem-bundle/pqc_verification"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_ID="${PQC_RUN_ID:-pqc_run_${STAMP}}"
DRY_RUN="${DRY_RUN:-1}"
PQC_ARCHIVE="${PQC_ARCHIVE:-0}"
OUT_DIR="${PQC_OUT_DIR:-$ROOT/artifacts/$RUN_ID}"
[[ "$OUT_DIR" == /* ]] || OUT_DIR="$ROOT/$OUT_DIR"

if [[ "$DRY_RUN" != "0" && "$DRY_RUN" != "1" ]]; then
  print -u2 "ERROR: DRY_RUN must be exactly 0 or 1"
  exit 64
fi
if [[ "$PQC_ARCHIVE" != "0" && "$PQC_ARCHIVE" != "1" ]]; then
  print -u2 "ERROR: PQC_ARCHIVE must be exactly 0 or 1"
  exit 64
fi
if [[ "$DRY_RUN" == "1" && "$PQC_ARCHIVE" == "1" ]]; then
  print -u2 "ERROR: archival is forbidden while DRY_RUN=1"
  exit 64
fi

if [[ -x "$ROOT/mcp-siem-bundle/.venv/bin/python" ]]; then
  PYTHON="${PQC_PYTHON:-$ROOT/mcp-siem-bundle/.venv/bin/python}"
else
  PYTHON="${PQC_PYTHON:-python3}"
fi
command -v "$PYTHON" >/dev/null 2>&1 || {
  print -u2 "ERROR: Python interpreter not found: $PYTHON"
  exit 1
}
if [[ "$PYTHON" == */* ]]; then
  [[ "$PYTHON" == /* ]] || PYTHON="$PWD/$PYTHON"
fi
if ! "$PYTHON" -c 'import re,sys; s=sys.argv[1]; raise SystemExit(0 if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", s) and s not in {".",".."} else 1)' \
    "$RUN_ID"; then
  print -u2 "ERROR: PQC_RUN_ID must be a simple filename-safe identifier"
  exit 64
fi

mkdir -p "${OUT_DIR:h}"
if ! mkdir -m 700 "$OUT_DIR"; then
  print -u2 "ERROR: output directory exists or cannot be created: $OUT_DIR"
  exit 1
fi
OUT_DIR="${OUT_DIR:A}"
CHECKS="$OUT_DIR/pqc_gate_status.tsv"
: > "$CHECKS"

mark() {
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$CHECKS"
}

snapshot_error=""
snapshot_file() {
  local source="$1"
  local destination="$2"
  snapshot_error=""
  snapshot_error="$("$PYTHON" "$COMPLIANCE/snapshot_pqc_file.py" "$source" "$destination")"
}

run_step() {
  local gate="$1"
  local logfile="$2"
  shift 2
  if "$@" >"$OUT_DIR/$logfile" 2>&1; then
    mark "$gate" "PASS" "command completed"
    print "PASS $gate"
  else
    local result=$?
    mark "$gate" "FAIL" "command exit $result"
    print -u2 "FAIL $gate (exit $result; see $OUT_DIR/$logfile)"
  fi
}

not_run() {
  mark "$1" "NOT_RUN" "$2"
  print "NOT RUN $1: $2"
}

CBOM_INPUT="${PQC_CBOM_PATH:-$COMPLIANCE/pqc_cbom_v1.json}"
OSCAL_SOURCE="$PQC_DIR/pqc_testing_oscal_component.json"
OSCAL_SNAPSHOT="$OUT_DIR/pqc_testing_oscal_component.json"
[[ -f "$CBOM_INPUT" ]] || {
  print -r -- "ERROR: CBOM not found: $CBOM_INPUT" > "$OUT_DIR/cbom_snapshot.log"
  mark "CBOM_SNAPSHOT" "FAIL" "CBOM input not found; see cbom_snapshot.log"
  print -u2 -r -- "ERROR: CBOM not found: $CBOM_INPUT"
  exit 1
}
run_step "CBOM_SNAPSHOT" "cbom_snapshot.log" "$PYTHON" \
  "$COMPLIANCE/snapshot_pqc_cbom.py" \
  --cbom "$CBOM_INPUT" \
  --evidence-root "${PQC_EVIDENCE_ROOT:-$ROOT}" \
  --out-dir "$OUT_DIR"

if snapshot_file "$OSCAL_SOURCE" "$OSCAL_SNAPSHOT"; then
  OSCAL_SNAPSHOT_READY=1
else
  OSCAL_SNAPSHOT_READY=0
  print -u2 "FAIL OSCAL snapshot: $snapshot_error"
fi

CBOM_SOURCE="$OUT_DIR/pqc_cbom.json"
cbom_args=("$COMPLIANCE/gate_pqc_cbom.py" "$CBOM_SOURCE"
  --report "$OUT_DIR/cbom_gate_report.json")
if [[ "$DRY_RUN" == "0" ]]; then
  cbom_args+=(--production --evidence-root "$OUT_DIR")
fi
run_step "CBOM_POLICY" "cbom_gate.log" "$PYTHON" "${cbom_args[@]}"

if command -v cyclonedx >/dev/null 2>&1; then
  run_step "CBOM_SCHEMA" "cbom_schema_validation.log" cyclonedx validate \
    --input-file "$CBOM_SOURCE" --input-format json --input-version v1_6 --fail-on-errors
else
  not_run "CBOM_SCHEMA" "check-jsonschema fallback is disabled; install the official CycloneDX CLI"
fi

run_step "CBOM_TESTS" "cbom_tests.log" env PQC_FINALIZER_TEST_PHASE=1 "$PYTHON" -m unittest discover \
  -s "$COMPLIANCE" -p 'test_*.py' -v

run_step "MCP_TESTS" "mcp_tests.log" "$PYTHON" -m unittest discover \
  -s "$ROOT/mcp-siem-bundle" -p 'test_*.py' -v

if "$PYTHON" -c 'import pytest' >/dev/null 2>&1; then
  run_step "PQC_FIXTURE_TESTS" "pqc_fixture_tests.log" "$PYTHON" -m pytest -v \
    "$PQC_DIR/test_pqc_acvp_fixtures.py" \
    "$PQC_DIR/test_pqc_tls_probe.py" \
    "$PQC_DIR/test_production_adapter_loader.py"
else
  not_run "PQC_FIXTURE_TESTS" "pytest is not installed in the selected Python environment"
fi

if command -v oscal-cli >/dev/null 2>&1; then
  if [[ "$OSCAL_SNAPSHOT_READY" == "1" ]]; then
    # oscal-cli 1.x exits 0 for `validate --help` without supporting `validate`,
    # so select the syntax from the advertised command list instead.
    oscal_help="$(oscal-cli --no-color --help 2>&1 || true)"
    oscal_validate=(oscal-cli component-definition validate)
    if grep -Eq '^[[:space:]]+validate([[:space:]]|$)' <<< "$oscal_help"; then
      oscal_validate=(oscal-cli validate)
    fi
    run_step "OSCAL_SCHEMA" "oscal_validation.log" "${oscal_validate[@]}" "$OSCAL_SNAPSHOT"
  else
    mark "OSCAL_SCHEMA" "FAIL" "OSCAL snapshot unavailable"
    print -u2 "FAIL OSCAL_SCHEMA: OSCAL snapshot unavailable"
  fi
else
  if [[ "$OSCAL_SNAPSHOT_READY" == "1" ]]; then
    not_run "OSCAL_SCHEMA" "oscal-cli is unavailable; JSON parsing is not OSCAL schema validation"
    run_step "OSCAL_JSON_SYNTAX" "oscal_json_syntax.log" \
      "$PYTHON" -m json.tool "$OSCAL_SNAPSHOT"
  else
    mark "OSCAL_SCHEMA" "FAIL" "OSCAL snapshot unavailable"
    print -u2 "FAIL OSCAL_SCHEMA: OSCAL snapshot unavailable"
  fi
fi

if [[ -n "${ACVP_PIN_MANIFEST:-}" ]]; then
  ACVP_PIN_MANIFEST_ABS="$ACVP_PIN_MANIFEST"
  [[ "$ACVP_PIN_MANIFEST_ABS" == /* ]] || ACVP_PIN_MANIFEST_ABS="$PWD/$ACVP_PIN_MANIFEST_ABS"
fi

if [[ -n "${PQC_ACVP_TEST_TARGET:-}" ]]; then
  if [[ -z "${ACVP_ROOT:-}" || -z "${ACVP_PIN_MANIFEST:-}" ||
        -z "${PQC_PRODUCTION_ADAPTER_MODULE:-}" ]]; then
    mark "ACVP_REAL" "FAIL" \
      "ACVP_ROOT, ACVP_PIN_MANIFEST and PQC_PRODUCTION_ADAPTER_MODULE are required"
    print -u2 "FAIL ACVP_REAL: set vector pins and the production adapter module"
  elif [[ "${PQC_ACVP_TEST_TARGET:A}" != "${PQC_DIR}/test_pqc_acvp_replay.py" ]]; then
    mark "ACVP_REAL" "FAIL" "PQC_ACVP_TEST_TARGET must be the repository's pinned replay harness"
    print -u2 "FAIL ACVP_REAL: use mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py"
  elif ! "$PYTHON" -c 'import pytest' >/dev/null 2>&1; then
    not_run "ACVP_REAL" "pytest unavailable; production ACVP suite was not run"
  elif [[ ! -d "${ACVP_ROOT:A}" || ! -f "$ACVP_PIN_MANIFEST_ABS" ||
          -L "$ACVP_PIN_MANIFEST_ABS" ||
          ! -f "${PQC_ACVP_TEST_TARGET:A}" ||
          -L "${PQC_ACVP_TEST_TARGET:A}" ||
          ! -f "$PQC_DIR/production_adapter_loader.py" ||
          -L "$PQC_DIR/production_adapter_loader.py" ]]; then
    mark "ACVP_REAL" "FAIL" \
      "ACVP root, pin manifest, replay target or adapter loader is missing"
    print -u2 "FAIL ACVP_REAL: vector root, pin manifest, replay target or adapter loader missing"
  else
    ACVP_ROOT_ABS="${ACVP_ROOT:A}"
    ACVP_TARGET="$PQC_ACVP_TEST_TARGET"
    ACVP_PLUGIN="$PQC_DIR/production_adapter_loader.py"
    ACVP_REPLAY_COPY="$OUT_DIR/test_pqc_acvp_replay.py"
    ACVP_PIN_COPY="$OUT_DIR/acvp_input_pin_manifest.json"
    ACVP_PLUGIN_COPY="$OUT_DIR/acvp_adapter_plugin.py"
    ACVP_COPY_FAILURES=()
    if ! snapshot_file "$ACVP_PIN_MANIFEST_ABS" "$ACVP_PIN_COPY"; then
      ACVP_COPY_FAILURES+=("pin manifest: $snapshot_error")
    fi
    if ! snapshot_file "$ACVP_PLUGIN" "$ACVP_PLUGIN_COPY"; then
      ACVP_COPY_FAILURES+=("adapter plugin: $snapshot_error")
    fi
    if ! snapshot_file "$ACVP_TARGET" "$ACVP_REPLAY_COPY"; then
      ACVP_COPY_FAILURES+=("replay harness: $snapshot_error")
    fi

    if (( ${#ACVP_COPY_FAILURES} )); then
      mark "ACVP_REAL" "FAIL" "${(j:; :)ACVP_COPY_FAILURES}"
      print -u2 "FAIL ACVP_REAL: ${(j:; :)ACVP_COPY_FAILURES}"
    else
      print -r -- "$PQC_PRODUCTION_ADAPTER_MODULE" > "$OUT_DIR/acvp_adapter_module.txt"
      print -r -- "${PQC_PRODUCTION_ADAPTER_FACTORY:-create_pqc_adapter}" \
        > "$OUT_DIR/acvp_adapter_factory.txt"
      if [[ -n "${ACVP_SOURCE_COMMIT:-}" ]]; then
        print -r -- "$ACVP_SOURCE_COMMIT" > "$OUT_DIR/acvp_source_commit.txt"
      fi
      if (cd "$OUT_DIR" &&
          PYTHONPATH="$OUT_DIR:${PQC_DIR}${PYTHONPATH:+:$PYTHONPATH}" \
            PYTHONDONTWRITEBYTECODE=1 \
            ACVP_ROOT="$ACVP_ROOT_ABS" ACVP_PIN_MANIFEST="$ACVP_PIN_COPY" \
            ACVP_PIN_REPORT="$OUT_DIR/acvp_vector_digests.json" \
            ACVP_ADAPTER_REPORT="$OUT_DIR/acvp_adapter_report.json" \
            "$PYTHON" -m pytest -v -p no:cacheprovider -p acvp_adapter_plugin \
            --junitxml="$OUT_DIR/junit-acvp.xml" \
            "$ACVP_REPLAY_COPY") >"$OUT_DIR/acvp_tests.log" 2>&1; then
        if "$PYTHON" "$COMPLIANCE/validate_acvp_evidence.py" \
            --junit "$OUT_DIR/junit-acvp.xml" \
            --pins "$OUT_DIR/acvp_vector_digests.json" \
            --adapter-report "$OUT_DIR/acvp_adapter_report.json" \
            --report "$OUT_DIR/acvp_evidence_validation.json" \
            >"$OUT_DIR/acvp_evidence_validation.log" 2>&1; then
          mark "ACVP_REAL" "PASS" "five pinned production adapter suites passed using retained harness copy"
          print "PASS ACVP_REAL"
        else
          local_result=$?
          mark "ACVP_REAL" "FAIL" "ACVP evidence validation exit $local_result"
          print -u2 "FAIL ACVP_REAL evidence validation (exit $local_result)"
        fi
      else
        local_result=$?
        mark "ACVP_REAL" "FAIL" "pytest exit $local_result"
        print -u2 "FAIL ACVP_REAL (exit $local_result; see $OUT_DIR/acvp_tests.log)"
      fi
    fi
  fi
else
  not_run "ACVP_REAL" "no production adapter test target supplied; fixture tests are not ACVP conformance"
fi

if [[ "${RUN_LIVE_TLS:-0}" == "1" ]]; then
  if (PQC_PROBE_LOG_DIR="$OUT_DIR" zsh "$PQC_DIR/probe_pqc_tls_govcloud.zsh") \
      >"$OUT_DIR/tls_probe_report.log" 2>&1; then
    mark "TLS_LIVE" "PASS" "default and forced hybrid TLS probes passed"
    print "PASS TLS_LIVE"
  else
    local_result=$?
    mark "TLS_LIVE" "FAIL" "probe exit $local_result"
    print -u2 "FAIL TLS_LIVE (exit $local_result; see $OUT_DIR/tls_probe_report.log)"
  fi
else
  not_run "TLS_LIVE" "RUN_LIVE_TLS is not 1; no network connections were attempted"
fi

if [[ -n "${PQC_CLOUDTRAIL_JSON:-}" ]]; then
  if [[ -z "${PQC_CLOUDTRAIL_START:-}" || -z "${PQC_CLOUDTRAIL_END:-}" ]]; then
    mark "CLOUDTRAIL" "FAIL" "explicit UTC start and end bounds are required"
    print -u2 "FAIL CLOUDTRAIL: explicit window required"
  elif [[ ! -f "$PQC_CLOUDTRAIL_JSON" || -L "$PQC_CLOUDTRAIL_JSON" ]]; then
    mark "CLOUDTRAIL" "FAIL" "CloudTrail export must be a regular non-symlink file"
    print -u2 "FAIL CLOUDTRAIL: export is missing, non-regular or a symlink"
  elif ! snapshot_file "$PQC_CLOUDTRAIL_JSON" "$OUT_DIR/cloudtrail_input.json"; then
    mark "CLOUDTRAIL" "FAIL" "$snapshot_error"
    print -u2 "FAIL CLOUDTRAIL: $snapshot_error"
  elif [[ -e "${PQC_CLOUDTRAIL_JSON:h}/scope_record.json" ||
          -L "${PQC_CLOUDTRAIL_JSON:h}/scope_record.json" ]] &&
       ! snapshot_file "${PQC_CLOUDTRAIL_JSON:h}/scope_record.json" \
           "$OUT_DIR/cloudtrail_scope_record.json"; then
    mark "CLOUDTRAIL" "FAIL" "scope record: $snapshot_error"
    print -u2 "FAIL CLOUDTRAIL: scope record: $snapshot_error"
  elif [[ -f "$OUT_DIR/cloudtrail_scope_record.json" ]] &&
       ! "$PYTHON" -c '
import hashlib, json, pathlib, sys
sys.path.insert(0, sys.argv[3])
from audit_pqc_cloudtrail import _unique_object
try:
    record = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"),
                        object_pairs_hook=_unique_object)
    digest = hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest()
    if not isinstance(record, dict) or record.get("scoped_export_sha256") != digest:
        raise ValueError("scoped export hash mismatch or missing")
    from audit_pqc_cloudtrail import _utc
    for field, supplied in (("window_start_utc", sys.argv[4]),
                            ("window_end_utc", sys.argv[5])):
        if _utc(record[field]) != _utc(supplied):
            raise ValueError(f"{field} does not match the requested audit window")
except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
    print(f"Invalid CloudTrail scope record: {exc}", file=sys.stderr)
    sys.exit(1)
' "$OUT_DIR/cloudtrail_scope_record.json" "$OUT_DIR/cloudtrail_input.json" "$COMPLIANCE" \
       "$PQC_CLOUDTRAIL_START" "$PQC_CLOUDTRAIL_END" \
       >"$OUT_DIR/cloudtrail_scope_validation.log" 2>&1; then
    mark "CLOUDTRAIL" "FAIL" "scope record does not match input or audit window; see cloudtrail_scope_validation.log"
    print -u2 "FAIL CLOUDTRAIL: scope record does not match input or audit window"
  else
    run_step "CLOUDTRAIL" "cloudtrail_audit.log" "$PYTHON" \
      "$COMPLIANCE/audit_pqc_cloudtrail.py" "$OUT_DIR/cloudtrail_input.json" \
      --event-source "${PQC_CLOUDTRAIL_EVENT_SOURCE:-s3.amazonaws.com}" \
      --start-utc "$PQC_CLOUDTRAIL_START" --end-utc "$PQC_CLOUDTRAIL_END" \
      --report "$OUT_DIR/cloudtrail_audit_report.json"
  fi
else
  not_run "CLOUDTRAIL" "no CloudTrail export supplied; no AWS lookup was attempted"
fi

"$PYTHON" "$COMPLIANCE/write_pqc_run_status.py" \
  --checks "$CHECKS" \
  --cbom-report "$OUT_DIR/cbom_gate_report.json" \
  --output "$OUT_DIR/pqc_finalization_status.json" \
  >"$OUT_DIR/finalization_status.log" 2>&1
"$PYTHON" "$COMPLIANCE/write_pqc_sha256_manifest.py" "$OUT_DIR"

print "Evidence directory: $OUT_DIR"
if ! "$PYTHON" -c 'import sys; bad=any(len(row.split("\t",2)) != 3 or row.split("\t",2)[1] == "FAIL" for row in open(sys.argv[1])); raise SystemExit(1 if bad else 0)' \
    "$CHECKS"; then
  print -u2 "LOCAL GATE FAILURE: inspect the per-gate logs; evidence is not finalizable."
  exit 2
fi
if [[ "$DRY_RUN" == "1" ]]; then
  print "DRY RUN: no AWS calls or live network probes unless RUN_LIVE_TLS=1."
  print "This run is not production-finalizable when any required gate is NOT_RUN."
  exit 0
fi

if ! "$PYTHON" -c 'import json,sys; raise SystemExit(0 if json.load(open(sys.argv[1]))["finalizable"] else 1)' \
    "$OUT_DIR/pqc_finalization_status.json"; then
  print -u2 "FINALIZATION INCOMPLETE: required evidence is missing or failed; AWS upload refused."
  exit 3
fi

if [[ "$PQC_ARCHIVE" == "1" ]]; then
  : "${AWS_PROFILE:?Set AWS_PROFILE to an explicitly authenticated GovCloud profile}"
  : "${PQC_AWS_REGION:?Set PQC_AWS_REGION explicitly}"
  : "${PQC_AWS_ACCOUNT:?Set the expected 12-digit AWS account explicitly}"
  : "${PQC_S3_BUCKET:?Set the target bucket explicitly}"
  : "${PQC_S3_PREFIX:?Set a unique relative S3 prefix explicitly}"
  : "${PQC_RETAIN_UNTIL:?Set the approved UTC COMPLIANCE retention date explicitly}"
  : "${PQC_ARCHIVE_RECEIPT:?Set a new receipt path outside the evidence directory}"
  : "${PQC_ACCEPT_IRREVERSIBLE_COMPLIANCE:?Set exact acknowledgement string}"
  "$PYTHON" "$COMPLIANCE/archive_pqc_run.py" \
    --run-dir "$OUT_DIR" --run-id "$RUN_ID" \
    --profile "$AWS_PROFILE" --region "$PQC_AWS_REGION" \
    --account "$PQC_AWS_ACCOUNT" --bucket "$PQC_S3_BUCKET" \
    --prefix "$PQC_S3_PREFIX" --retain-until "$PQC_RETAIN_UNTIL" \
    --receipt "$PQC_ARCHIVE_RECEIPT" \
    --acknowledgement "$PQC_ACCEPT_IRREVERSIBLE_COMPLIANCE"
else
  print "Gates passed, but no archive requested (PQC_ARCHIVE=0)."
fi
