# MCP SIEM bundle

Post-quantum verification tooling is in
[`pqc_verification/`](pqc_verification/README.md). It includes pinned ACVP replay,
fail-closed keygen/signature/cipher suite evidence, an OpenSSL 3.5+ TLS probe,
and an OSCAL 1.1.2 proposed component mapping.

Standalone Python 3.10+ tooling; no changes to the React application. Save these
files to disk rather than pasting Python or YAML into an interactive shell.
All included identities, packages, schemas and staging events are synthetic.

## Complete local dry run (macOS zsh or Linux)

From this directory:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m unittest -v test_mcp_siem_failure_modes
python3 run_dry_run.py
```

`output/mcp_staging_audit.ndjson` contains three clean, hash-chained events.
`output/mcp_exfiltration_attack.ndjson` contains a tainted read and an outbound
invocation exactly 60 seconds later. The runner **must** see a clean checkpoint
pass and exactly `SIG-SIEM-EXFIL-CHAIN` for the attack, or it exits nonzero.
It also produces a synthetic CycloneDX SBOM, CSV/JSON pins, a checkpoint,
both validation reports and a SHA-256 file manifest. No AWS credentials,
existing `siem_api_audit.py`, pytest, or AWS CLI are needed for this dry run.
Do not mix unrelated evidence into the output directory.
Ready-made reproducible NDJSON, SBOM and checkpoint files are also committed
under `fixtures/`; regenerate them with
`python3 generate_synthetic_staging.py --out-dir fixtures`.

## Real evidence

```sh
python3 build_mcp_pinned_schemas.py "/absolute/path/to/sbom.json"
python3 mcp_jcs_audit_validator.py \
  --input "/absolute/path/to/audit.ndjson" \
  --manifest mcp_pinned_schemas.json \
  --expected-final-hash "$TRUSTED_FINAL_HASH" \
  --expected-event-count "$TRUSTED_EVENT_COUNT" \
  --output mcp_jcs_validation_report.json
```

Obtain the final hash and count from an **independently authenticated checkpoint**
at the producer, not from the stream being checked. Without both, the report can
pass local consistency checks but `checkpoint_verified` is false. A self-generated
checkpoint is useful for synthetic testing only. Full streams start with SHA-256
of the empty string; chunk validation requires a separately trusted predecessor
hash via the Python API. Each chunk call validates that chunk only: it continues
the cryptographic chain from the trusted predecessor, but duplicate-ID, timestamp,
and tainted-read/correlation state established before the chunk boundary are not
authenticated or carried into that call. Do not interpret an independently
checkpointed chunk as proof of cross-chunk replay, ordering, or exfiltration
history. This implementation chains the entire event, including its predecessor
hash; producers must use the identical convention.

Only CycloneDX components with explicit `mcp.server_id`, one SHA-256 package
digest and `mcp.schema_hash_sha256` enter the allowlist. Missing/empty manifests,
duplicate IDs, invalid digests and pin drift fail closed. Trust/authenticate the
SBOM and manifest separately; a digest alone does not prove a package signature.

The event format follows `generate_synthetic_staging.make_event`. It additionally
requires `caller.session_id` to avoid correlating unrelated sessions. Boolean
audience/HITL fields must actually be JSON booleans. Required approvals need an
approver, justification digest, APPROVED decision and a UTC timestamp no later
than invocation. Unknown schema versions, malformed nested objects, duplicate
JSON keys, non-finite or JCS-unsafe numbers, duplicate event IDs, out-of-order
timestamps, broken chains and empty streams produce failures. Records over
1 MiB are rejected. Reports include exact input and manifest digests.

RFC 8785 uses the pinned `rfc8785` implementation (including ECMAScript number
formatting and UTF-16 key ordering), **not** `json.dumps(sort_keys=True)`.
Changing from the original approximate hashing requires producers to migrate;
existing approximate hashes are not silently accepted.

## 60-second detection and limitations

Correlation requires an earlier untrusted read in the same
`(caller.sub, caller.client_id, caller.session_id)` and a subsequent outbound/write
tool at an inclusive elapsed time of **0 through 60 seconds**. Multiple reads
refresh the window. Taint labels and exact tool names are listed in
`TAINT_SOURCES`/`OUTBOUND_TOOLS`; qualified `tools/http_post` and `server.http_post`
are supported. Review these lists against your actual gateway tool registry
before deployment. Arbitrary aliases and tools outside this registry are not
automatically classified. A single tainted outbound event is not a two-event chain.
The rule indicates a **potential** exfiltration chain, not proof of stolen data.

The Sigma pack consumes **flattened `findings` entries** from validator reports
and selects every finding with `severity: critical`.
It deliberately does not pretend that a 64-character hash regex compares a pin,
or that an AND on one log record performs ordered multi-event correlation.
Backend field mapping and ingestion of failed reports must be configured and
tested in your SIEM. Treat *any* `passed: false` result as a pipeline gate failure,
including high-severity parsing/schema errors not covered by this critical rule.

This is an offline detector, not an enforcement gateway. Taint/authorization
metadata must come from trusted instrumentation. It does not verify JWT
signatures/issuer policy, determine which tools require HITL, bind approval to
arguments cryptographically, enforce egress, quarantine sessions, validate
response payloads, or measure SIEM ingestion latency/key age. Secret scanning is
heuristic, examines decoded strings as well as raw JSON, and never prints matched
values; it cannot detect every encoded/unknown secret. Failed raw evidence may
contain secrets and must not be sent to a SIEM or immutable archive unredacted.
The report does not establish regulatory compliance.

State grows with unique event IDs and active sessions; use bounded, trusted
stream segments for large deployments. Do not validate files concurrently being
written. Offline success does not guarantee a live alert arrives within 60s;
that requires streaming correlation and measured end-to-end delivery.

## Archival and finality

The zsh wrapper delegates to Python and defaults to a validated local snapshot
without **any** AWS calls:

```sh
zsh archive_mcp_siem_bundle.zsh \
  --input "/absolute/path/to/audit.ndjson" \
  --manifest "/absolute/path/to/pinned.json" \
  --expected-final-hash "$TRUSTED_FINAL_HASH" \
  --expected-event-count "$TRUSTED_EVENT_COUNT"
```

For real evidence only, add `--execute`, explicit `--region`, `--account`,
`--bucket`, a fresh `--prefix`, UTC `--retention-until`, a new `--receipt` path,
and `--accept-irreversible-compliance I_ACCEPT_IRREVERSIBLE_COMPLIANCE`.
**COMPLIANCE retention cannot be shortened or removed, even by account root.**
Choose the legal retention date yourself; none is hardcoded. AWS CLI v2 must
support conditional `put-object --if-none-match`, and permissions must cover STS,
bucket configuration, uploads, version-specific HEAD and checksum retrieval
(including KMS permissions when applicable). Use your explicitly selected AWS
profile; this bundle does not unset credentials or modify account configuration.

Archival snapshots the audit and pins, reruns all checks with the trusted
checkpoint, and uploads these two files, fresh validation and a checksum manifest.
It does not blindly upload stale reports or unvalidated extra files. Synthetic
fixture IDs are refused on execution; this is a guard against accidents, **not**
an authenticity test. Account/partition, expected bucket owner, Object Lock and
versioning are checked before upload. Conditional writes prevent replacing
existing keys. Every uploaded version is checked for checksum, size, COMPLIANCE
mode and exact retention date before it is marked verified.

The receipt is written to a flushed/fsynced sibling temporary file and atomically
replaced after each upload and verification, with the parent directory fsynced.
`complete` becomes true only after all four versions verify. S3 has no atomic multi-object
commit: failures may leave irreversible partial uploads. Inspect the receipt and
reconcile remote versions after a failure; do not report success or automatically
retry into the same prefix. A lost upload response can leave a version not listed
in the receipt. Protect/back up the receipt independently and use external
signing/anchoring for authenticity; this code does not create a digital signature.
Live AWS archival has **not** been performed by this bundle's dry run.

## OSCAL: do not merge different document models

The original code inserted a `component-definition` next to an SSP root, which
does not constitute a valid OSCAL SSP. The helper now accepts **only an existing
component-definition**, preserves other components and idempotently adds 14
explicitly *proposed* control mappings:

```sh
python3 merge_oscal_mcp_controls.py component-definition.json merged.json \
  --control-source "/path/or/URI/to/the/selected/catalog-or-profile.json"
```

Validate the entire result against your pinned official OSCAL schema and resolve
control IDs against that catalog (including `au-9.3`) before using it. An SSP
requires model-specific component/implemented-requirement integration and evidence
review; this helper refuses an SSP rather than falsely asserting completion.
The existing `siem_api_audit.py` and your real SBOM, SSP and NDJSON were not supplied:
their API behavior, lag thresholds and real-data results cannot be certified here.
