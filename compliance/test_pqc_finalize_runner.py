import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "run_pqc_finalize.zsh"
REPLAY_HARNESS = ROOT / "mcp-siem-bundle/pqc_verification/test_pqc_acvp_replay.py"


@unittest.skipUnless(shutil.which("zsh"), "zsh is required to exercise the finalizer")
class PqcFinalizeRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name).resolve()
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.output = self.work / "evidence"

        python = self.bin / "python"
        python.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['-c', 'import pytest']:\n"
            "    raise SystemExit(0)\n"
            "if '-m' in args and args[args.index('-m') + 1] == 'unittest':\n"
            "    output = pathlib.Path(os.environ['PQC_OUT_DIR'])\n"
            "    source = args[args.index('-s') + 1]\n"
            "    with (output / 'unittest_invocations.jsonl').open('a') as stream:\n"
            "        stream.write(json.dumps({\n"
            "            'source': pathlib.Path(source).name,\n"
            "            'phase': os.environ.get('PQC_FINALIZER_TEST_PHASE'),\n"
            "        }) + '\\n')\n"
            "    raise SystemExit(0)\n"
            "if '-m' in args and args[args.index('-m') + 1] == 'pytest':\n"
            "    if '--junitxml=' in ' '.join(args):\n"
            "        output = pathlib.Path(os.environ['PQC_OUT_DIR'])\n"
            "        harness = output / 'test_pqc_acvp_replay.py'\n"
            "        if str(harness) not in args or not harness.is_file():\n"
            "            print('replay did not use retained harness', file=sys.stderr)\n"
            "            raise SystemExit(91)\n"
            "        (output / 'replay_harness_invocation.txt').write_text(str(harness))\n"
            "    raise SystemExit(0)\n"
            "if args and args[0].endswith('validate_acvp_evidence.py'):\n"
            "    raise SystemExit(0)\n"
            "if args and args[0].endswith('audit_pqc_cloudtrail.py'):\n"
            "    pathlib.Path(os.environ['PQC_OUT_DIR'], 'cloudtrail_audit_invoked').touch()\n"
            "    raise SystemExit(0)\n"
            "if args and args[0].endswith('snapshot_pqc_file.py'):\n"
            "    failures = os.environ.get('PQC_TEST_FAIL_SNAPSHOTS', '').split(',')\n"
            "    if pathlib.Path(args[2]).name in failures:\n"
            "        print('snapshot copy failed; partial destination removed')\n"
            "        raise SystemExit(1)\n"
            f"os.execv({os.sys.executable!r}, [{os.sys.executable!r}, *args])\n",
            encoding="utf-8",
        )
        python.chmod(0o700)

        for name in ("cyclonedx", "oscal-cli"):
            cli = self.bin / name
            script = "#!/bin/sh\nexit 0\n"
            if name == "oscal-cli":
                script = (
                    '#!/bin/sh\n'
                    'for arg in "$@"; do\n'
                    '  if test "$arg" = --help; then\n'
                    '    printf "The following are available commands:\\n"\n'
                    '    printf "   component-definition Perform an operation\\n"\n'
                    '    if test "${OSCAL_TEST_SYNTAX:-legacy}" = generic; then\n'
                    '      printf "   validate             Validate a document\\n"\n'
                    '    fi\n'
                    '    exit 0\n'
                    '  fi\n'
                    'done\n'
                    'printf "%s\\n" "$@" > "$PQC_OUT_DIR/oscal_args.txt"\n'
                    'if test "${OSCAL_TEST_SYNTAX:-legacy}" = generic; then\n'
                    '  test "$1" = validate\n'
                    'else\n'
                    '  test "$1" = component-definition && test "$2" = validate\n'
                    'fi\n'
                )
            cli.write_text(script, encoding="utf-8")
            cli.chmod(0o700)

        self.cloudtrail = self.work / "cloudtrail.json"
        self.cloudtrail.write_text('{"Records":[]}\n', encoding="utf-8")
        self.acvp_root = self.work / "acvp"
        self.acvp_root.mkdir()
        files = {}
        for family in (
            "ML-KEM-keyGen-FIPS203",
            "ML-KEM-encapDecap-FIPS203",
            "ML-DSA-keyGen-FIPS204",
            "ML-DSA-sigGen-FIPS204",
            "ML-DSA-sigVer-FIPS204",
        ):
            folder = self.acvp_root / family
            folder.mkdir()
            for name in ("prompt.json", "expectedResults.json"):
                path = folder / name
                path.write_text('{"algorithm":"test","testGroups":[]}\n', encoding="utf-8")
                files[f"{family}/{name}"] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.pin_manifest = self.work / "pins.json"
        self.pin_manifest.write_text(json.dumps({"files": files}), encoding="utf-8")

    def _run(self, fail_snapshots=(), cbom_path=None, oscal_syntax="legacy"):
        env = os.environ.copy()
        env.update({
            "PATH": f"{self.bin}:{env['PATH']}",
            "PQC_PYTHON": str(self.bin / "python"),
            "PQC_OUT_DIR": str(self.output),
            "PQC_RUN_ID": "runner-test",
            "PQC_CBOM_PATH": str(cbom_path or ROOT / "compliance/pqc_cbom_v1.json"),
            "PQC_EVIDENCE_ROOT": str(ROOT),
            "PQC_ACVP_TEST_TARGET": str(REPLAY_HARNESS),
            "PQC_PRODUCTION_ADAPTER_MODULE": "test_adapter",
            "ACVP_ROOT": str(self.acvp_root),
            "ACVP_PIN_MANIFEST": str(self.pin_manifest),
            "PQC_CLOUDTRAIL_JSON": str(self.cloudtrail),
            "PQC_CLOUDTRAIL_START": "2026-12-25T00:00:00Z",
            "PQC_CLOUDTRAIL_END": "2026-12-26T00:00:00Z",
            "DRY_RUN": "1",
            "PQC_ARCHIVE": "0",
            "RUN_LIVE_TLS": "0",
            "PQC_TEST_FAIL_SNAPSHOTS": ",".join(fail_snapshots),
            "OSCAL_TEST_SYNTAX": oscal_syntax,
        })
        env.pop("PQC_FINALIZER_TEST_PHASE", None)
        return subprocess.run(
            ["zsh", str(RUNNER)],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def _status(self):
        return json.loads((self.output / "pqc_finalization_status.json").read_text())

    def _manifest_names(self):
        manifest = self.output / "pqc_verification_suite.sha256"
        return {line.split("  ", 1)[1] for line in manifest.read_text().splitlines()}

    def test_missing_cbom_records_startup_failure(self):
        missing = self.work / "missing-cbom.json"
        result = self._run(cbom_path=missing)

        self.assertEqual(result.returncode, 1)
        self.assertIn(f"ERROR: CBOM not found: {missing}", result.stderr)
        self.assertEqual(
            (self.output / "pqc_gate_status.tsv").read_text(),
            "CBOM_SNAPSHOT\tFAIL\tCBOM input not found; see cbom_snapshot.log\n",
        )
        self.assertIn(str(missing), (self.output / "cbom_snapshot.log").read_text())
        self.assertFalse((self.output / "pqc_finalization_status.json").exists())

    def test_runner_test_phase_marker_is_scoped_to_cbom_unittest_discovery(self):
        result = self._run()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invocations = [
            json.loads(line)
            for line in (self.output / "unittest_invocations.jsonl").read_text().splitlines()
        ]
        self.assertEqual(
            invocations,
            [
                {"source": "compliance", "phase": "1"},
                {"source": "mcp-siem-bundle", "phase": None},
            ],
        )

    def test_oscal_validation_uses_syntax_advertised_by_installed_cli(self):
        for syntax, command in (
            ("legacy", ["component-definition", "validate"]),
            ("generic", ["validate"]),
        ):
            with self.subTest(syntax=syntax):
                result = self._run(oscal_syntax=syntax)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    (self.output / "oscal_args.txt").read_text().splitlines(),
                    [*command, str(self.output / "pqc_testing_oscal_component.json")],
                )
                self.assertEqual(self._status()["checks"]["OSCAL_SCHEMA"]["status"], "PASS")
                shutil.rmtree(self.output)

    def test_failed_snapshots_are_recorded_and_partial_files_excluded(self):
        result = self._run((
            "acvp_input_pin_manifest.json",
            "cloudtrail_input.json",
            "pqc_testing_oscal_component.json",
        ))

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        status = self._status()
        for gate in ("ACVP_REAL", "CLOUDTRAIL", "OSCAL_SCHEMA"):
            self.assertEqual(status["checks"][gate]["status"], "FAIL")
        self.assertIn("partial destination removed", status["checks"]["ACVP_REAL"]["detail"])
        self.assertIn("partial destination removed", status["checks"]["CLOUDTRAIL"]["detail"])
        self.assertIn("cbom_gate_report.json", self._manifest_names())
        self.assertIn("pqc_finalization_status.json", self._manifest_names())
        self.assertIn("pqc_verification_suite.sha256", {
            entry.name for entry in self.output.iterdir()
        })
        for failed_copy in (
            "acvp_input_pin_manifest.json",
            "cloudtrail_input.json",
            "pqc_testing_oscal_component.json",
        ):
            self.assertFalse((self.output / failed_copy).exists())
            self.assertNotIn(failed_copy, self._manifest_names())
        self.assertTrue((self.output / "test_pqc_acvp_replay.py").is_file())
        self.assertFalse((self.output / "replay_harness_invocation.txt").exists())

    def test_replay_executes_retained_harness_and_manifests_it(self):
        result = self._run()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        status = self._status()
        self.assertEqual(status["checks"]["ACVP_REAL"]["status"], "PASS")
        self.assertEqual(status["checks"]["CLOUDTRAIL"]["status"], "PASS")
        retained = self.output / "test_pqc_acvp_replay.py"
        self.assertTrue(retained.is_file())
        self.assertEqual(retained.read_bytes(), REPLAY_HARNESS.read_bytes())
        self.assertEqual(
            (self.output / "replay_harness_invocation.txt").read_text(),
            str(retained),
        )
        names = self._manifest_names()
        self.assertIn(retained.name, names)
        self.assertIn("acvp_input_pin_manifest.json", names)
        self.assertIn("cloudtrail_input.json", names)
        self.assertIn("pqc_finalization_status.json", names)

    def test_cloudtrail_scope_record_is_retained_or_fails_the_gate(self):
        record = self.work / "scope_record.json"
        record.write_text(json.dumps({
            "scoped_export_sha256": hashlib.sha256(self.cloudtrail.read_bytes()).hexdigest(),
            "window_start_utc": "2026-12-25T00:00:00Z",
            "window_end_utc": "2026-12-26T00:00:00Z",
        }), encoding="utf-8")
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.output / "cloudtrail_scope_record.json").read_bytes(),
                         record.read_bytes())
        self.assertIn("cloudtrail_scope_record.json", self._manifest_names())
        shutil.rmtree(self.output)

        result = self._run(("cloudtrail_scope_record.json",))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        check = self._status()["checks"]["CLOUDTRAIL"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("scope record", check["detail"])

    def test_cloudtrail_scope_record_must_match_audited_snapshot(self):
        record = self.work / "scope_record.json"
        digest = hashlib.sha256(self.cloudtrail.read_bytes()).hexdigest()
        start = "2026-12-25T00:00:00Z"
        end = "2026-12-26T00:00:00Z"
        for content in (
            json.dumps({"scoped_export_sha256": "0" * 64}),
            json.dumps({"kept_record_count": 1}),
            "not json",
            json.dumps({"scoped_export_sha256": digest})[:-1]
            + ', "scoped_export_sha256": "' + digest + '"}',
            json.dumps({
                "scoped_export_sha256": digest,
                "window_start_utc": "2026-12-24T00:00:00Z",
                "window_end_utc": end,
            }),
            json.dumps({
                "scoped_export_sha256": digest,
                "window_start_utc": start,
                "window_end_utc": "2026-12-27T00:00:00Z",
            }),
        ):
            with self.subTest(content=content):
                record.write_text(content, encoding="utf-8")
                result = self._run()
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                check = self._status()["checks"]["CLOUDTRAIL"]
                self.assertEqual(check["status"], "FAIL")
                self.assertIn("scope record", check["detail"])
                self.assertFalse((self.output / "cloudtrail_audit_invoked").exists())
                shutil.rmtree(self.output)

    def test_scope_record_accepts_equivalent_utc_offsets(self):
        record = self.work / "scope_record.json"
        record.write_text(json.dumps({
            "scoped_export_sha256": hashlib.sha256(self.cloudtrail.read_bytes()).hexdigest(),
            "window_start_utc": "2026-12-24T19:00:00-05:00",
            "window_end_utc": "2026-12-25T19:00:00-05:00",
        }), encoding="utf-8")
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.output / "cloudtrail_audit_invoked").exists())

    def test_replay_with_symlinked_temporary_root(self):
        actual = self.work / "actual"
        actual.mkdir()
        link = self.work / "linked"
        link.symlink_to(actual, target_is_directory=True)
        nested = type(self)("test_replay_executes_retained_harness_and_manifests_it")
        temp = SimpleNamespace(name=str(link), cleanup=lambda: None)
        try:
            with patch.object(tempfile, "TemporaryDirectory", return_value=temp):
                nested.setUp()
            nested.test_replay_executes_retained_harness_and_manifests_it()
        finally:
            nested.doCleanups()

    def test_adapter_and_harness_copy_failures_are_individually_recorded(self):
        for destination, label in (
            ("acvp_adapter_plugin.py", "adapter plugin"),
            ("test_pqc_acvp_replay.py", "replay harness"),
        ):
            with self.subTest(destination=destination):
                result = self._run((destination,))
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                status = self._status()
                self.assertEqual(status["checks"]["ACVP_REAL"]["status"], "FAIL")
                self.assertIn(label, status["checks"]["ACVP_REAL"]["detail"])
                self.assertIn(
                    "partial destination removed", status["checks"]["ACVP_REAL"]["detail"]
                )
                self.assertEqual(status["checks"]["CLOUDTRAIL"]["status"], "PASS")
                self.assertFalse((self.output / destination).exists())
                names = self._manifest_names()
                self.assertNotIn(destination, names)
                self.assertIn("pqc_finalization_status.json", names)
                self.assertIn("cbom_gate_report.json", names)
                self.assertFalse((self.output / "replay_harness_invocation.txt").exists())
                shutil.rmtree(self.output)


if __name__ == "__main__":
    unittest.main()
