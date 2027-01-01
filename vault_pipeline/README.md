# Local-only vault inventory pipeline

This replaces the malformed pasted installer with checked-in Python and POSIX
shell files. Python 3.10+ and macOS or Linux are required; zsh is not required.
It uses the repository's existing pinned `rfc8785` dependency instead of a
partial reimplementation of JSON canonicalization.

From a checkout of this repository, paste this **command**, not the file contents,
into Terminal:

```sh
sh vault_pipeline/install.sh "$HOME/vault_pipeline" "$HOME/Documents/Personal/file_inventory.csv"
```

The destination must not already exist. Installation creates a private virtual
environment, installs the pinned dependency from PyPI, compiles the Python files,
runs synthetic tests, then runs the real inventory in **dry-run** mode. A failed
installation is left for inspection; choose a fresh destination for a retry.
Omit the inventory argument to install and test without accessing real files.
No source files or legal documents are uploaded. Do not commit generated packets
or real inventories to this public repository.

## What the eight stages actually do

1. Validate CSV structure and absolute source paths; exclude sealed paths.
2. Read **every included file**, checking any existing valid inventory SHA-256.
3. Record filename normalization plans; rename only with explicit `--apply`.
4. Label identical SHA-256 entries without deleting any files.
5. Write an RFC 8785 manifest and explicitly identified custom Merkle tree.
6. Reverify entry hashes, counts, tree, and the current source bytes.
7. Generate an unsigned report describing only checks actually performed.
8. Verify packet checksums and publish a new, private per-run directory.

Required CSV header: `Full_Path`. Other columns, including existing classification
metadata, are preserved. Missing/error digests are computed, not trusted; a
previously valid digest that disagrees with the source stops the run before
renaming. Categories are not inferred from filenames, and sealed entries are not
exported into the packet. Sources must be regular files, not symlinks. Quiesce
writers before running; the process detects ordinary concurrent changes but does
not take a filesystem snapshot or protect against a hostile concurrent writer.

Defaults exclude any path component containing `77XYZ9_LATEST` (case-insensitive).
Add `--sealed-root /absolute/private/directory` repeatedly to exclude other roots.
This is a path policy, **not content-based detection of sealed material**: review
the inventory and supply all applicable roots. `--include-sealed` explicitly
disables these exclusions; outputs remain private but still need manual review
before disclosure. Do not run even in dry-run mode against protected evidence
without authorization; reading can update access metadata.

```sh
# Inspect the dry-run audit before requesting filename changes.
"$HOME/vault_pipeline/.venv/bin/python" "$HOME/vault_pipeline/pipeline.py" run \
  "$HOME/Documents/Personal/file_inventory.csv" \
  --output "$HOME/vault_pipeline/runs" --apply

# Substitute the actual run directory printed on completion.
"$HOME/vault_pipeline/.venv/bin/python" "$HOME/vault_pipeline/pipeline.py" verify \
  "$HOME/vault_pipeline/runs/run-REPLACE_WITH_RUN_ID"
```

The output contains `inventory.csv`, `inventory.rfc8785.json`,
`rename_audit.jsonl`, `verification_report.txt`, and `SHA256SUMS`. Use the printed
run directory; previous runs are never reused. Each packet refers to sources at
their current locations, so later moves or edits make source verification fail.
Checksums stored alongside files are not independently trusted signatures.

Apply mode uses same-directory hard-link/unlink operations to avoid overwriting
an existing destination. The filesystem must support hard links. Each intent is
flushed to the audit before changing the source; successful changes are recorded
after verification. This is **not a transaction**: a failure can leave completed
renames or both source and destination links. Do not retry blindly. Inspect the
audit and the printed `.incomplete-*` directory. Failed runs never receive a
`run-*` completion directory.

The tree sorts file digest bytes, uses these digests directly as leaves, hashes
concatenated child nodes, and duplicates an odd last child. **It is not RFC 6962**;
no RFC 6962 proofs are produced or accepted.

## Boundaries

No AWS upload, Object Lock configuration, ISO creation, disc burning, automatic
certificate, court filing, or service is performed. A read-only ISO alone would
not establish physical WORM storage. The separate AWS smoke-test infrastructure
on the linked task's branch is not invoked or modified by this installer.

This tool does not sign declarations, assert personal knowledge, determine
admissibility, or establish that a seal applies. Do not use the pasted certificate
or proposed order as factual proof of events that have not occurred. A qualified
declarant must review actual results, and counsel should verify the applicable
sealing procedures and proposed factual findings before filing.

For development, install the existing `mcp-siem-bundle/requirements.txt` in an
isolated environment, then run `python vault_pipeline/test_pipeline.py`.
