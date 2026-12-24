"""Focused regression tests for bounded TLS probes and retained transcripts."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PROBE = Path(__file__).with_name("probe_pqc_tls_govcloud.zsh")


def _zsh() -> str:
    configured = os.environ.get("ZSH_BIN")
    binary = configured or shutil.which("zsh")
    if not binary:
        pytest.skip("zsh is unavailable; set ZSH_BIN to a zsh 5.9 binary")
    return binary


def _fake_openssl(tmp_path: Path) -> Path:
    binary = tmp_path / "fake-openssl"
    binary.write_text("""#!/bin/sh
case "$1" in
  version) echo "OpenSSL 3.5.0 test"; exit 0 ;;
  list) echo "X25519MLKEM768"; exit 0 ;;
  s_client)
    if [ "${FAKE_TLS_MODE:-pass}" = timeout ]; then
      echo "fake handshake started"
      exec sleep 5
    fi
    echo "Verification: OK"
    echo "Negotiated TLS1.3 group: X25519MLKEM768"
    exit 0
    ;;
esac
exit 2
""")
    binary.chmod(0o700)
    return binary


def _run_probe(tmp_path: Path, mode: str) -> subprocess.CompletedProcess[str]:
    env = os.environ | {
        "OPENSSL_BIN": str(_fake_openssl(tmp_path)),
        "PQC_ENDPOINTS": "service.example:443",
        "PQC_TLS_TIMEOUT_SECONDS": "1",
        "FAKE_TLS_MODE": mode,
    }
    return subprocess.run(
        [_zsh(), str(PROBE)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def _retained_log_dir(result: subprocess.CompletedProcess[str]) -> Path:
    match = re.search(r"TLS transcripts retained in: (.+)", result.stdout)
    assert match, result.stdout + result.stderr
    logdir = Path(match.group(1))
    assert logdir.is_dir()
    return logdir


def test_standalone_probe_retains_successful_transcripts(tmp_path: Path):
    result = _run_probe(tmp_path, "pass")

    assert result.returncode == 0, result.stdout + result.stderr
    logdir = _retained_log_dir(result)
    assert "Verification: OK" in (logdir / "default-service_example-443.log").read_text()
    assert "Verification: OK" in (logdir / "forced-service_example-443.log").read_text()


def test_both_handshakes_timeout_and_keep_diagnostic_transcripts(tmp_path: Path):
    result = _run_probe(tmp_path, "timeout")

    assert result.returncode == 2
    logdir = _retained_log_dir(result)
    for name in ("default-service_example-443.log", "forced-service_example-443.log"):
        transcript = (logdir / name).read_text()
        assert "fake handshake started" in transcript
        assert "timed out after 1 seconds" in transcript
    assert "default=UNKNOWN(TIMEOUT(rc=124))" in result.stdout
    assert "forced=FAILED(TIMEOUT(rc=124))" in result.stdout
