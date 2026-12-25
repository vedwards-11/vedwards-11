from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from production_adapter_loader import ADAPTER_METHODS, load_adapter


def _adapter_type():
    return type("Adapter", (), {name: lambda self, *args: None for name in ADAPTER_METHODS})


def test_load_adapter_records_external_module_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    module_path = tmp_path / "external_pqc_adapter.py"
    module_path.write_text("# production adapter identity fixture\n")
    module = ModuleType("external_pqc_adapter")
    module.__file__ = str(module_path)
    module.create_pqc_adapter = _adapter_type
    monkeypatch.setitem(sys.modules, module.__name__, module)
    report_path = tmp_path / "adapter-report.json"

    adapter = load_adapter(module.__name__, "create_pqc_adapter", report_path)

    assert all(callable(getattr(adapter, name, None)) for name in ADAPTER_METHODS)
    report = json.loads(report_path.read_text())
    assert report["module"] == module.__name__
    assert report["source_sha256"] == hashlib.sha256(module_path.read_bytes()).hexdigest()


def test_load_adapter_rejects_missing_protocol_method(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    module_path = tmp_path / "incomplete_pqc_adapter.py"
    module_path.write_text("# incomplete adapter identity fixture\n")
    module = ModuleType("incomplete_pqc_adapter")
    module.__file__ = str(module_path)
    module.create_pqc_adapter = lambda: object()
    monkeypatch.setitem(sys.modules, module.__name__, module)

    with pytest.raises(pytest.fail.Exception, match="missing callable methods"):
        load_adapter(module.__name__, "create_pqc_adapter", tmp_path / "adapter-report.json")
