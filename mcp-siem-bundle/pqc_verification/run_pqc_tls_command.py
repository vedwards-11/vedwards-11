#!/usr/bin/env python3
"""Run one TLS probe command with a deadline and a durable transcript."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 4:
        print("Usage: run_pqc_tls_command.py SECONDS LOG -- COMMAND [ARGS...]", file=sys.stderr)
        return 64
    try:
        timeout = int(sys.argv[1])
    except ValueError:
        print("ERROR: timeout must be an integer", file=sys.stderr)
        return 64
    if not 1 <= timeout <= 300 or sys.argv[3] != "--" or len(sys.argv) < 5:
        print("ERROR: invalid timeout or missing command", file=sys.stderr)
        return 64

    log_path = Path(sys.argv[2])
    try:
        with log_path.open("wb") as transcript:
            result = subprocess.run(
                sys.argv[4:],
                stdin=subprocess.DEVNULL,
                stdout=transcript,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        return result.returncode
    except subprocess.TimeoutExpired:
        message = f"\nERROR: TLS handshake timed out after {timeout} seconds\n"
        with log_path.open("ab") as transcript:
            transcript.write(message.encode("utf-8"))
        return 124
    except OSError as exc:
        message = f"\nERROR: TLS command could not be run: {exc}\n"
        with log_path.open("ab") as transcript:
            transcript.write(message.encode("utf-8"))
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
