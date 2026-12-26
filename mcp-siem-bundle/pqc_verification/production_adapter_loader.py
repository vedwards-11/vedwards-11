"""Pytest bridge to a production adapter module outside this repository."""
from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

ADAPTER_METHODS = (
    "ml_kem_keygen_internal",
    "ml_kem_encaps_internal",
    "ml_kem_decaps_internal",
    "ml_kem_encap_key_check",
    "ml_kem_decap_key_check",
    "ml_dsa_keygen_internal",
    "ml_dsa_sign_internal",
    "ml_dsa_verify_internal",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_adapter(module_name: str, factory_name: str, report_path: Path) -> Any:
    if not module_name:
        pytest.fail("PQC_PRODUCTION_ADAPTER_MODULE must name the production adapter module")
    if not factory_name or not factory_name.isidentifier():
        pytest.fail("PQC_PRODUCTION_ADAPTER_FACTORY must be a Python identifier")

    module = importlib.import_module(module_name)
    factory = getattr(module, factory_name, None)
    if not callable(factory):
        pytest.fail(
            f"{module_name}.{factory_name} must be a callable production adapter factory"
        )

    adapter = factory()
    missing = [name for name in ADAPTER_METHODS if not callable(getattr(adapter, name, None))]
    if missing:
        pytest.fail("Production adapter is missing callable methods: " + ", ".join(missing))

    module_file = getattr(module, "__file__", None)
    if not isinstance(module_file, str) or not Path(module_file).is_file():
        pytest.fail("Production adapter module must resolve to a regular source file")
    source_path = Path(module_file).resolve(strict=True)
    report = {
        "module": module_name,
        "factory": factory_name,
        "source_file": source_path.name,
        "source_sha256": _sha256_file(source_path),
        "scope": "adapter source identity only; not a digest of imported crypto binaries",
    }
    Path(report_path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return adapter


@pytest.fixture(scope="session")
def pqc_adapter() -> Any:
    report_path = os.environ.get("ACVP_ADAPTER_REPORT")
    if not report_path:
        pytest.fail("ACVP_ADAPTER_REPORT is required to bind the loaded adapter source")
    return load_adapter(
        os.environ.get("PQC_PRODUCTION_ADAPTER_MODULE", "").strip(),
        (os.environ.get("PQC_PRODUCTION_ADAPTER_FACTORY") or "create_pqc_adapter").strip(),
        Path(report_path),
    )
