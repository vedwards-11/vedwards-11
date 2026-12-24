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

The parent `mcp-siem-bundle/.venv` must also have the pinned `rfc8785`
dependency for the existing MCP regression tests. No dependencies are
installed or upgraded automatically by the finalizer.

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
* **CBOM_SCHEMA:** when installed, `cyclonedx validate` checks the complete
  CycloneDX JSON schema. The local policy gate is not a replacement for this
  validator; missing CLI is recorded as NOT_RUN and prevents finalization.
* **CBOM_TESTS / MCP_TESTS / PQC_FIXTURE_TESTS:** local regression and synthetic
  fixtures; these do not test deployed cryptography.
* **ACVP_REAL:** set `PQC_ACVP_TEST_TARGET`, `ACVP_ROOT` and
  `ACVP_PIN_MANIFEST`. The target must execute all five replay functions from
  `mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py` using a fixture
  that wraps the actual application's production API. The finalizer also
  checks JUnit for exactly five passing, non-skipped tests and checks digests
  for all five vector families. A separate library provider certificate does
  not automatically validate your application binding, binary, configuration,
  or deployment.
* **OSCAL_SCHEMA:** requires `oscal-cli validate <file>` to succeed. JSON
  syntax alone is not OSCAL schema validation. Control mappings remain
  proposals until checked against the selected catalog and implementation
  evidence is assessed.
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
checksum, size, COMPLIANCE mode and retention date. It writes and fsyncs a
separate partial receipt before upload and preserves it on failures.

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
