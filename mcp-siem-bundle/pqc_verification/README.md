# PQC verification package

This package is a **harness and probe**, not proof that a service or hybrid
installation is PQC-ready. KAT replay, endpoint results and adversarial testing
require a real, authenticated build and real production bindings.

## 1. ACVP replay

Install only pytest locally, set the ACVP JSON corpus and provide an exact pin
manifest:

```zsh
python3 -m pytest -v test_pqc_acvp_fixtures.py test_pqc_tls_probe.py
```

The harness file `test_pqc_acvp_replay.py` is for an integration repository that
defines `pqc_adapter` in `conftest.py` around the real production crypto API.
It is not a self-contained proof and must not be run with a fake/test adapter
in a production-attestation job.

The pin manifest format is:

```json
{
  "files": {
    "/absolute/path/to/ML-KEM-encapDecap-FIPS203/prompt.json": "64-hex",
    "/absolute/path/to/ML-KEM-encapDecap-FIPS203/expectedResults.json": "64-hex"
  }
}
```

Relative manifest keys are also accepted when matched below `ACVP_ROOT`.
`ACVP_PIN_MANIFEST` and `ACVP_ROOT` are mandatory for replay tests. Missing files,
unknown functions/interfaces, differing prompt/expected case sets, adapter
exceptions, byte mismatches and digest changes produce FAIL. An adapter fixture
must wrap the application's production serialization and cryptographic API; the
library below is not tested merely by running the harness.

The ML-KEM encap/decap family must include encapsulation, decapsulation,
encapsulation-key-check and decapsulation-key-check vectors for each of
ML-KEM-512, ML-KEM-768 and ML-KEM-1024. The replay rejects an incomplete
parameter-set/operation profile before accepting the family.

ML-KEM keygen seed format `d || z` is implemented for
decapsulation tests, while expanded `dk` is also accepted. The adapter must not
silently derive a key unless the vector explicitly names `d/z` or a supported
ACVP keyFormat. A missing `keyFormat` is accepted only when both `d` and `z`
are supplied; unknown explicit formats fail. ML-DSA external signature
interfaces are reported as unsupported rather than silently skipped.
Deterministic vectors use `rnd=None` with
`deterministic=true`; non-deterministic vectors require a vector `rnd`.

ML-KEM and ML-DSA key-generation replay is included for NIST seed formats.
Project Wycheproof/dudect is not included: those artifacts require separate
pinned corpora and must be added to the same CI evidence contract before a claim
of adversarial/timing-complete SA-11 coverage.

## 2. TLS probe

OpenSSL 3.5 or newer is required; OpenSSL is not a PQC service unless the server
negotiates the same hybrid group. Run:

```zsh
chmod +x probe_pqc_tls_govcloud.zsh
./probe_pqc_tls_govcloud.zsh
./probe_pqc_tls_govcloud.zsh --cloudtrail /path/to/CloudTrail.json \
  --start-utc 2026-12-24T00:00:00Z --end-utc 2026-12-25T00:00:00Z
```

The script verifies service certificates and hostnames and stops on an
unreadable/invalid trust setup. It records complete default and forced
X25519MLKEM768 handshakes and preserves each OpenSSL transcript. Requiring both
negotiations to report the exact group prevents a classical default handshake
from being mislabeled as deployed hybrid TLS. The probe does not test a real
downgrade attack or prove that other clients cannot downgrade.

Each handshake has a 30-second default deadline, configurable with
`PQC_TLS_TIMEOUT_SECONDS` from 1 to 300 seconds. Transcript files are retained
in `PQC_PROBE_LOG_DIR` when set; standalone runs create and report a persistent
`pqc-probe.*` directory in the current working directory.

CloudTrail TLS fields are not a portable key-exchange inventory and may be absent
or unverifiable. The optional audit script reports only explicit non-PQ
`tlsDetails.keyExchange` values, counts unknown/missing coverage and
never converts missing observations into "PQ negotiated."

The script does not add AWS API calls and does not claim that AWS endpoints
support this RFC 10024 group unless the live probe verifies it. Live network
tests require release-approved egress and DNS/service certificates.

## 3. OSCAL

`pqc_testing_oscal_component.json` is an OSCAL 1.1.2 component-definition.
Its controls are mappings and proposed evidence requirements, not implemented
claims. It must be pinned and validated against OSCAL 1.1.2, then mapped into
the exact catalog/profile in use. `sa-11` and `ca-8` are especially not satisfied
by the ACVP harness alone.
