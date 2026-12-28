# PQC evidence collection and finalization

`run_pqc_finalize.zsh` is a local evidence collector. It defaults to a
non-networked **dry run** and does not sign, attest, or upload artifacts.
The checked-in CBOM is a synthetic design baseline. Its PASS means only that
the declared inventory matches the local policy; it is deliberately not
production evidence and cannot pass `DRY_RUN=0`.

## Safe local run

```zsh
python3 -m venv mcp-siem-bundle/.venv
mcp-siem-bundle/.venv/bin/python -m pip install -r mcp-siem-bundle/requirements.txt
mcp-siem-bundle/.venv/bin/python -m pip install pytest
DRY_RUN=1 ./run_pqc_finalize.zsh
```

The runner records per-gate PASS / FAIL / NOT_RUN, test logs, CBOM and OSCAL
inputs, fixture tests, a machine-readable finalization status and a SHA-256
manifest. NOT_RUN gates never count as finalizable. The current dry run is
expected to mark real ACVP replay, live TLS, CloudTrail and official OSCAL
schema validation NOT_RUN unless their real inputs and tools are supplied.
It may still finish locally with `finalizable: false`; that is an honest
dry-run success, not deployment completion.

If the CBOM input is missing, the runner exits 1 and records the failure in
`pqc_gate_status.tsv` and `cbom_snapshot.log`. An interrupted startup may still
leave an incomplete directory without a finalization status; retain any terminal
output and exit code to diagnose it.

The finalizer retains and runs a copy of the ACVP replay harness alongside its
copied adapter plugin and pin manifest. OSCAL, ACVP, and CloudTrail snapshot
sources must be regular non-symlink files, including the ACVP pin manifest.
The snapshot copy opens each source without following a final-component symlink
and creates each destination exclusively; parent directory symlinks are not
prohibited. A failed copy is recorded against its gate, removal of any partial
destination is attempted, and independent evidence gates continue to run.

The parent `mcp-siem-bundle/.venv` must also have the pinned `rfc8785`
dependency for the existing MCP regression tests. No dependencies are
installed or upgraded automatically by the finalizer.

For test discovery, run `PQC_ARCHIVE=0 python3 -m pytest --collect-only -q`
from the repository root. The pytest configuration excludes archived run
directories from automatic discovery; an explicitly named replay harness can
still be collected. The real ACVP replay requires the production inputs below.

## macOS operator sequence for real evidence

Tool installation is only a prerequisite; it does not produce evidence or
clear a gate. The commands below assume the repository root is
`~/vedwards-11-pr4`, Homebrew `openssl@3` is installed, and the official
CycloneDX and OSCAL CLIs are on `PATH`. They never enable S3 archival.

### Prepare candidate ACVP inputs

```zsh
cd ~/vedwards-11-pr4
set -euo pipefail
export PATH="$HOME/.oscal-cli/bin:$PATH"

ACVP_INPUT_DIR="$PWD/artifacts/acvp-input-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$ACVP_INPUT_DIR"

if [[ ! -d acvp_vectors/.git ]]; then
  git clone --depth 1 --filter=blob:none --sparse \
    https://github.com/usnistgov/ACVP-Server.git acvp_vectors
fi
git -C acvp_vectors sparse-checkout set \
  gen-val/json-files/ML-KEM-keyGen-FIPS203 \
  gen-val/json-files/ML-KEM-encapDecap-FIPS203 \
  gen-val/json-files/ML-DSA-keyGen-FIPS204 \
  gen-val/json-files/ML-DSA-sigGen-FIPS204 \
  gen-val/json-files/ML-DSA-sigVer-FIPS204

export ACVP_ROOT="$PWD/acvp_vectors/gen-val/json-files"
export ACVP_SOURCE_COMMIT="$(git -C acvp_vectors rev-parse HEAD)"
export ACVP_PIN_MANIFEST="$ACVP_INPUT_DIR/acvp-vector-pins.json"
python3 - "$ACVP_ROOT" "$ACVP_PIN_MANIFEST" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2])
families = (
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
)
files = {}
for family in families:
    for filename in ("prompt.json", "expectedResults.json"):
        path = root / family / filename
        if not path.is_file():
            raise SystemExit(f"Required ACVP file missing: {path}")
        files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
output.write_text(json.dumps({"files": files}, indent=2) + "\n", encoding="utf-8")
print(f"Pinned {len(files)} ACVP input files")
PY
git -C acvp_vectors rev-parse HEAD > "$ACVP_INPUT_DIR/acvp-source-commit.txt"
```

The clone and sparse-checkout above are only candidate vector acquisition, not
an approved corpus. The current default branch may contain external ML-DSA
signature or verification groups that the replay harness deliberately rejects;
the gate will fail if those unsupported groups are present. Do not filter or
skip such cases. An operator must obtain and document organization- or
provenance-approved compatible corpus material before setting `ACVP_ROOT`,
and verify the exact commit and pin manifest. No compatible approved corpus is
identified by this repository, and this recipe does not guarantee that
`ACVP_REAL` can pass.

The generated hashes detect later changes but do not independently authenticate
the upstream vectors. Verify the repository, exact commit and hashes against
your organization-approved NIST corpus provenance before using them as pins.
The `ACVP_REAL` target must be an integration test whose `pqc_adapter` fixture
calls the actual production API. `liboqs-python` being installed, or running
the synthetic fixture tests, is not that adapter and cannot clear this gate.

### Supply production inputs and run gates without archiving

Set these paths to the actual production adapter and evidence on the Mac.
The production CBOM must classify every required asset as
`production-observed` and reference a real evidence file plus its SHA-256;
do not edit the checked-in design CBOM to claim observation.

```zsh
export OPENSSL_BIN="$(brew --prefix openssl@3)/bin/openssl"
export PQC_CBOM_PATH="/absolute/path/to/production-observed-cbom.json"
export PQC_EVIDENCE_ROOT="/absolute/path/to/production-evidence-root"
export PQC_ACVP_TEST_TARGET="$PWD/mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py"
export PQC_PRODUCTION_ADAPTER_MODULE="your_application.crypto.pqc_acvp_adapter"
export PQC_PRODUCTION_ADAPTER_FACTORY="create_pqc_adapter"
export PYTHONPATH="/absolute/path/to/your/application/python/source${PYTHONPATH:+:$PYTHONPATH}"
export ACVP_ROOT="$PWD/acvp_vectors/gen-val/json-files"

export PQC_CLOUDTRAIL_JSON="/absolute/path/to/scoped-s3-cloudtrail-export.json"
export PQC_CLOUDTRAIL_START="$(date -u -v-24H +%Y-%m-%dT%H:%M:%SZ)"
export PQC_CLOUDTRAIL_END="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export PQC_CLOUDTRAIL_EVENT_SOURCE="s3.amazonaws.com"

"$OPENSSL_BIN" version
"$OPENSSL_BIN" list -tls-groups -tls1_3 | grep -i X25519MLKEM768
RUN_LIVE_TLS=1 DRY_RUN=0 PQC_ARCHIVE=0 ./run_pqc_finalize.zsh
```

`DRY_RUN=0` here enables the production CBOM policy check; with
`PQC_ARCHIVE=0`, this command does not upload to AWS. `RUN_LIVE_TLS=1` makes
real TLS connections to the three default GovCloud endpoints. Run it only on
an approved network and retain the generated `artifacts/pqc_run_*/` directory.
The finalizer tests `default` and forced hybrid negotiation, verifies
certificates/hostnames, and saves endpoint transcripts. `pipefail` is already
enabled in the runner; do not pipe away its exit status.

For ACVP, the exact replay target in this repository is
`mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py`. The runner's
`production_adapter_loader.py` is a bridge: it imports the application-owned
module named by `PQC_PRODUCTION_ADAPTER_MODULE`, calls the configured factory,
checks every required protocol method, and records the module source SHA-256.
This keeps production-specific implementation outside the audit repository
while still running its actual adapter against the pinned vector corpus.
The adapter must implement the `PQCAdapter` protocol declared by the replay
target by calling the actual production cryptographic API: ML-KEM keygen,
encapsulation, decapsulation and key checks, plus ML-DSA keygen, signing and
verification. The five tests then require passing JUnit cases and all ten
prompt/expected-results vector-file digests. The repository intentionally
does not contain or invent the application-specific calls. Include the
deployed crypto library/binary identity and digest as separate CBOM evidence;
the adapter source digest does not identify imported crypto binaries.
`liboqs-python` by itself is a prototype API, not proof of the deployed
application binding or a production-validated module, and cannot be used to
claim production ACVP conformance in place of that adapter.

The external factory must return an object implementing these methods with
byte inputs/outputs and the parameter names shown:

```python
ml_kem_keygen_internal(param_set, d, z) -> (ek, dk)
ml_kem_encaps_internal(param_set, ek, m) -> (ciphertext, shared_secret)
ml_kem_decaps_internal(param_set, dk, ciphertext) -> shared_secret
ml_kem_encap_key_check(param_set, ek) -> bool
ml_kem_decap_key_check(param_set, dk) -> bool
ml_dsa_keygen_internal(param_set, seed) -> (public_key, secret_key)
ml_dsa_sign_internal(param_set, secret_key, message, rnd, deterministic) -> signature
ml_dsa_verify_internal(param_set, public_key, message, signature) -> bool
```

The protocol deliberately exposes internal deterministic inputs (`d`, `z`,
`m`, and `rnd`) because these replay suites compare exact ACVP outputs.
If the production provider only exposes randomized public operations, do not
fake these methods or synthesize passing JUnit results: that provider can have
a separate API smoke/interoperability check, but it does not satisfy this
ACVP replay gate.

The runner invokes OSCAL validation as `oscal-cli validate <snapshot-file>`
when `oscal-cli --help` lists a top-level `validate` command, and otherwise as
`oscal-cli component-definition validate <snapshot-file>` (the 1.x syntax). Do
not probe with `oscal-cli validate --help`: version 1.0.3 exits 0 for it even
though it has no such command. Ensure the installed CLI is on `PATH`;
the gate relies on its exit status, so verify the log if the executable is
unfamiliar or prints usage rather than validating.

### CloudTrail source must include the right event category

Do **not** use `aws cloudtrail lookup-events` as an S3 traffic export:
`LookupEvents`/Event history is for management and Insights events, not S3
data-event history. S3 `tlsDetails.keyExchange` can appear in S3 management and
data events, but data-event logging must have been configured on a trail or
CloudTrail Lake event data store. Obtain the actual S3 data-event records from
that configured source, preserve the original export, and set
`PQC_CLOUDTRAIL_JSON` to a JSON export the audit accepts (`Records` or
`Events`). Verify trail selectors/query scope and delivery coverage separately.
A passing audit proves only that every matching event in the supplied export
has the expected field and value; it cannot prove the export is complete.

The audit selects records by `eventSource` only, not by bucket or event
category. `CLOUDTRAIL: PASS` therefore does not establish that the export covers
the intended bucket, contains any of its data events, or contains all of them.
Before relying on a pass, separately record the trail's event selectors and the
number of events in the export with `eventCategory` of `Data` for that bucket.

From January 18, 2027, trails that already log S3 data events also receive S3
lifecycle and authentication-failure events, subject to their selectors and
billed at standard data-event rates. Check the audit requirement before
excluding them. See
[Understanding CloudTrail events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html).

### Separate QDM001 and federal AWS lanes

QDM001 uses the commercial profile `aws-project-us-east-2` in `us-east-2`.
Federal evidence uses `techsavvy-govcloud` in `us-gov-west-1`. Keep their
buckets, KMS keys, identities, and evidence exports separate. These checks do
not configure IAM, bucket policies, KMS, or prove that separation by themselves.
Never commit evidence or credentials to this public repository.

The QDM001 staging and checksum scripts are not in this repository. Before
using external copies, inspect their hardcoded profiles, regions and bucket
names; the preflight cannot control what they do:

```zsh
export QDM001_ACCOUNT=123456789012 QDM001_BUCKET=your-commercial-bucket
export QDM001_BUCKET_OWNER=123456789012
zsh compliance/check_qdm001_commercial.zsh
```

Replace the example IDs and bucket with approved values. The check verifies the
caller partition and account, bucket owner, and bucket region; it runs no
staging or verification scripts and changes no AWS resources. External scripts
must enforce the same checks themselves, at the point of each AWS operation.
Do not treat their success as PE sign-off or evidence sealing.

For federal CloudTrail evidence, use the actual trail delivery prefix, including
any configured S3 prefix or organization ID. Use a new directory outside the
repository and an appropriately protected local filesystem:

```zsh
python3 compliance/fetch_govcloud_cloudtrail.py \
  --bucket your-govcloud-trail-bucket \
  --caller-account 123456789012 --bucket-owner 123456789012 \
  --trail-prefix AWSLogs/123456789012/CloudTrail/us-gov-west-1 \
  --start-date 2026-12-26 --end-date 2026-12-28 \
  --output-dir /secure/path/new-govcloud-evidence
python3 compliance/audit_pqc_cloudtrail.py \
  /secure/path/new-govcloud-evidence/cloudtrail_s3_raw.json \
  --start-utc 2026-12-26T00:00:00Z --end-utc 2026-12-28T23:59:59Z \
  --report /secure/path/new-govcloud-evidence/audit.json
```

Supply actual account IDs and approved paths, and select the audit event-time
window independently. The fetcher checks the caller account and partition and
the bucket owner and region, retains original compressed logs and their hashes,
and combines **all** records without filtering by service or key exchange.
Publication requires an atomic no-replace directory rename; unsupported
platforms or filesystems fail without publishing the export.
Retrieval and parse errors fail the run; an incomplete output directory must
not be treated as an export. S3 log delivery dates are not event-time bounds:
the auditor rejects S3 events outside its window, and delivery can be delayed.
Because the fetcher combines whole delivery-date files, late delivery alone can
place events outside the window and fail the audit. Do not change the window to
obtain a pass. Set it from the audit scope before inspecting results, fetch at
least one delivery date past its end, and derive a separately scoped copy:

```zsh
python3 compliance/scope_cloudtrail_export.py \
  /secure/path/new-govcloud-evidence/cloudtrail_s3_raw.json \
  --start-utc 2026-12-26T00:00:00Z --end-utc 2026-12-27T23:59:59Z \
  --bucket your-evidence-bucket --output-dir /secure/path/new-scoped-evidence
```

It verifies the export against the hashed original logs, leaves both unchanged,
and excludes only records whose `eventTime` is outside the window. Classical,
missing and malformed observations are kept so the audit still fails on them.
`scope_record.json` holds the source hashes, the selection rule, and the
excluded counts. The command exits 2 without publishing when the window has no
parseable in-window data events for the named bucket, and rejects a fetch without
a later delivery date. Set `PQC_CLOUDTRAIL_JSON` to `cloudtrail_scoped.json`; the
finalizer retains a `scope_record.json` beside it when present and verifies that
its scoped-export hash and UTC audit bounds match the input snapshot and requested
window. This is a behavioral CLOUDTRAIL gate requirement, not merely retained
documentation: if a record is present, missing fields, malformed content, or
a mismatch fails that gate before the audit runs. If no record is present, the
audit proceeds without this provenance check. Keep the original export directory
with the run evidence.
Confirm selectors, delivery completeness, event-time scope, and provenance
separately. A missing `tlsDetails.keyExchange` is an audit failure, not a pass.
Use these files only for the federal lane, not the QDM001 closeout.

### Check the new run before considering archival

```zsh
RUN_DIR="$(ls -td artifacts/pqc_run_* | head -n 1)"
jq '{finalizable, cbom_production_evidence, required_gates, checks}' \
  "$RUN_DIR/pqc_finalization_status.json"
jq -e '.finalizable == true and .cbom_production_evidence == true' \
  "$RUN_DIR/pqc_finalization_status.json"
shasum -a 256 "$RUN_DIR/pqc_verification_suite.sha256"
```

Proceed only if the status JSON says `finalizable: true`, production evidence
is true, every required check is `PASS`, and the input provenance has been
reviewed. A new successful schema check or TLS probe does not make the
design-only CBOM production evidence. The finalizer snapshots the CloudTrail
export and ACVP pin manifest into the run bundle so their exact bytes are
hashed. It does not retain the CycloneDX CLI's schema.

## Gates and their evidentiary limits

* **CBOM_POLICY:** validates a curated CycloneDX 1.6 inventory against exact
  approved algorithms, parameter sets, OIDs, NIST quantum levels, unique
  component references and required assets. The provided file says
  `design-only`. A hand-curated CBOM does not discover every algorithm used in
  a repository or running workload. Production mode requires every asset to
  link to an existing evidence file by relative path and SHA-256; a hash binds
  bytes, not truth or authorship.
  The runner snapshots each referenced evidence file into the run directory,
  rewrites the CBOM references to those copied bytes, and includes all copies
  and the source-CBOM digest in the final manifest.
* **CBOM_SCHEMA:** `cyclonedx validate` checks the complete CycloneDX JSON
  schema when the official CLI is installed. The repository does not provide
  a trusted, pinned, self-contained fallback and the `check-jsonschema`/
  `PQC_CYCLONEDX_SCHEMA` fallback is disabled. If the official CLI is absent,
  this gate is `NOT_RUN`, not a pass. The local policy gate is not a replacement
  for schema validation.
* **CBOM_TESTS / MCP_TESTS / PQC_FIXTURE_TESTS:** local regression and synthetic
  fixtures; these do not test deployed cryptography.
* **ACVP_REAL:** set `PQC_ACVP_TEST_TARGET`, `ACVP_ROOT` and
  `ACVP_PIN_MANIFEST`. `ACVP_SOURCE_COMMIT` is recorded when set. The target
  must execute all five replay functions from
  `mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py` using a fixture
  that wraps the actual application's production API. The finalizer also
  checks JUnit for exactly five passing, non-skipped tests and checks digests
  for all five vector families. A separate library provider certificate does
  not automatically validate your application binding, binary, configuration,
  or deployment.
* **OSCAL_SCHEMA:** requires the installed CLI's validation command, selected
  as described above, to succeed. JSON syntax
  alone is not OSCAL schema validation. Control mappings remain proposals until
  checked against the selected catalog and implementation evidence is assessed.
* **TLS_LIVE:** only attempted when `RUN_LIVE_TLS=1`. The probe requires OpenSSL
  3.5+, hostname and certificate verification, and both default and forced
  `X25519MLKEM768` handshakes. Supply a trust bundle with `PQC_CA_FILE` or
  `PQC_CA_DIR` if platform defaults are insufficient. Set
  `PQC_ENDPOINTS=host1:443,host2:443` to override endpoints. This is live
  network activity, not part of dry run.
* **CLOUDTRAIL:** set `PQC_CLOUDTRAIL_JSON`, an explicit
  `PQC_CLOUDTRAIL_START` and `PQC_CLOUDTRAIL_END` UTC window, and optionally
  `PQC_CLOUDTRAIL_EVENT_SOURCE`. The audit reads the documented
  `tlsDetails.keyExchange` field, rejects classical or missing observations,
  and hashes the supplied export. It cannot prove the export is complete or
  that CloudTrail was configured to deliver all expected data events.
  When a neighboring `scope_record.json` is present, its export hash and audit
  bounds must match the snapshotted export and requested window or the gate
  fails before running the audit.
  `aws cloudtrail lookup-events` does not retrieve S3 data-event history;
  use the configured trail's delivered logs or CloudTrail Lake when data-event
  coverage is required.

`DRY_RUN=0` executes configured evidence gates. It does **not** make missing
gates pass. If any required evidence is absent or fails, the runner exits
nonzero and archives nothing. Do not copy synthetic vectors or the design CBOM
into production evidence paths.

## Optional irreversible S3 archival

Only after all required gates pass, archival can be separately enabled with
`DRY_RUN=0` and `PQC_ARCHIVE=1`. Supply all required values interactively from
your own approved environment:

```zsh
AWS_PROFILE=your-profile \
PQC_AWS_REGION=your-govcloud-region \
PQC_AWS_ACCOUNT=your-12-digit-account \
PQC_S3_BUCKET=your-bucket \
PQC_S3_PREFIX=unique/approved/prefix \
PQC_RETAIN_UNTIL=YYYY-MM-DDTHH:MM:SSZ \
PQC_ARCHIVE_RECEIPT=/secure/path/new-receipt.json \
PQC_ACCEPT_IRREVERSIBLE_COMPLIANCE=I_ACCEPT_IRREVERSIBLE_COMPLIANCE \
PQC_ARCHIVE=1 DRY_RUN=0 ./run_pqc_finalize.zsh
```

No account, bucket, SSO profile, prefix or retention date is embedded. The
finalizer does not run `aws sso login` or swallow authentication failures.
Before upload, the archiver checks the selected AWS identity and partition,
expected bucket owner, GovCloud bucket region, Object Lock and versioning.
It also requires explicit bucket default encryption and confirms the uploaded
version's server-side encryption.
It rechecks every evidence hash, packages all listed evidence files (not merely
the hash list), uses a conditional write, and checks the exact uploaded version,
checksum, size, COMPLIANCE mode and retention date. It also reads and records
the version's legal-hold status (`ON` or `OFF`) without changing it. An explicit
`NoSuchObjectLockConfiguration` response to the legal-hold read is recorded as
`OFF` (unset); missing status or denied access leaves the receipt incomplete.
The principal needs permission to read the object's legal hold. It writes and
fsyncs a separate partial receipt before upload and preserves it on failures.

COMPLIANCE retention is irreversible until expiration. A failed transfer can
still leave a remote object; inspect remote versions and the receipt before any
retry. SHA-256 manifests do not authenticate the evidence producer. Preserve
the receipt and manifest independently and use an organization-approved
signature/attestation process if origin authenticity is required. No S3 call
was made by the repository's dry-run validation.

## Corrections to the proposed shortcut

`liboqs`/`liboqs-python` is useful for API smoke tests and prototype
interoperability, but its upstream project explicitly says it is intended for
prototyping and experimentation, not production. Running its exposed
`generate_keypair_seed`, `decap_secret`, or `verify_with_ctx_str` APIs is not a
substitute for a validated production provider, ACVP certificate, or tests of
the production application's wrapper. The present package therefore does not
install `liboqs` or mark its APIs as a production gate.

CloudTrail's current S3 PQ-TLS field is `tlsDetails.keyExchange`, not
`keyExchangeAlgorithm`. Availability is service/event-type specific. Missing
fields are unknown coverage, never proof of hybrid negotiation.

The supplied PDF was not present in the repository or workspace, so this work
could not compare implementation to that design document. No real ACVP corpus,
production adapter, CloudTrail export, endpoint approval, or production CBOM
evidence was provided. Therefore the design is **not yet fully finalized or
attested**; the dry-run output states exactly which gates remain open.

References:

* [Open Quantum Safe liboqs security/support limitations](https://github.com/open-quantum-safe/liboqs/blob/main/SECURITY.md)
* [AWS S3 PQ-TLS CloudTrail key-exchange field](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-s3-post-quantum-tls-aws-cloudtrail/)
* [CycloneDX 1.6 JSON schema](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.6.schema.json)
* [OSCAL CLI validation guide](https://oscal-cli.metaschema.dev/guides/validating-oscal.html)
