import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import rfc8785


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "smoke_test_sbx_worm.zsh"
FAKE_AWS = r'''#!/usr/bin/env python3
import base64, hashlib, json, os, sys
from datetime import datetime, timedelta, timezone

args = sys.argv[1:]
def value(flag):
    return args[args.index(flag) + 1]

with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"args": args, "env": {key: os.environ.get(key) for key in
        ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
         "AWS_SESSION_TOKEN", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
         "AWS_ENDPOINT_URL_S3", "AWS_EC2_METADATA_DISABLED")}}) + "\n")
state_path = os.environ["FAKE_STATE"]
try:
    with open(state_path) as f:
        state = json.load(f)
except FileNotFoundError:
    state = {}
service, command = args[:2]
if (service, command) == ("sts", "get-caller-identity"):
    default_account = "000000000000" if "--endpoint-url" in args else "123456789012"
    account = os.environ.get("FAKE_ACCOUNT", default_account)
    partition = os.environ.get("FAKE_PARTITION", "aws")
    print(json.dumps({"Account": account, "Arn": f"arn:{partition}:sts::{account}:assumed-role/test/session", "UserId": "id"}))
elif (service, command) == ("s3api", "put-object"):
    key = value("--key")
    with open(value("--body"), "rb") as f:
        body = f.read()
    state[key] = {"body": base64.b64encode(body).decode(), "version": str(len(state) + 1)}
    with open(state_path, "w") as f:
        json.dump(state, f)
    print(json.dumps({"VersionId": state[key]["version"]}))
elif (service, command) == ("s3api", "head-object"):
    key = value("--key")
    entry = state[key]
    checksum = base64.b64encode(hashlib.sha256(base64.b64decode(entry["body"])).digest()).decode()
    receipt = key.endswith(".jcs.json")
    fault = os.environ.get("FAKE_FAULT", "")
    if fault == ("receipt-checksum" if receipt else "raw-checksum"):
        checksum = base64.b64encode(b"wrong").decode()
    print(json.dumps({"ChecksumSHA256": checksum,
        "VersionId": "wrong" if receipt and fault == "receipt-version" else entry["version"],
        "ObjectLockMode": "NONE" if receipt and fault == "receipt-lock" else "GOVERNANCE",
        "ObjectLockRetainUntilDate": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()}))
elif (service, command) == ("lambda", "invoke"):
    event = json.loads(value("--payload"))
    key = event["detail"]["object"]["key"]
    body = json.loads(base64.b64decode(state[key]["body"]))
    replay = key.endswith("-replay.jcs.json")
    response = {"errorMessage": "Replay detected"} if replay else {
        "status": "VERIFIED_AND_TAGGED", "session_id": body["session_id"], "s3_server_utc": "2026-01-01T00:00:00Z"}
    with open(args[args.index("--output") - 1], "w") as f:
        json.dump(response, f)
    print(json.dumps({"StatusCode": 200, **({"FunctionError": "Unhandled"} if replay else {})}))
elif (service, command) == ("s3api", "delete-object"):
    error = "InvalidRequest" if os.environ.get("FAKE_FAULT") == "delete-invalid" else "AccessDenied"
    print(f"An error occurred ({error}) when calling the DeleteObject operation: denied", file=sys.stderr)
    sys.exit(255)
else:
    sys.exit(f"unexpected fake aws invocation: {args}")
'''


class SmokeSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("zsh"):
            raise unittest.SkipTest("zsh is required")
        cls.aws = ROOT / "aws"
        if cls.aws.exists():
            raise RuntimeError(f"refusing to overwrite {cls.aws}")
        cls.aws.write_text(FAKE_AWS)
        cls.aws.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        cls.aws.unlink()

    def setUp(self):
        self.prefix = ROOT / (".smoke-test-" + uuid.uuid4().hex)
        self.log = Path(str(self.prefix) + ".log")
        self.state = Path(str(self.prefix) + ".json")
        self.config = Path(str(self.prefix) + ".config")
        self.addCleanup(self.cleanup_files)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
        self.env.update({
            "PATH": str(ROOT) + os.pathsep + os.environ["PATH"],
            "HOME": "/dev/null",
            "PYTHONPATH": str(Path(rfc8785.__file__).resolve().parent.parent),
            "AWS_CONFIG_FILE": "/dev/null",
            "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
            "FAKE_LOG": str(self.log),
            "FAKE_STATE": str(self.state),
            "SMOKE_MODE": "localstack",
            "AWS_ENDPOINT_URL": "http://localhost:4566",
            "WORM_BUCKET": "explicit-bucket",
        })

    def cleanup_files(self):
        for path in (self.log, self.state, self.config):
            path.unlink(missing_ok=True)

    def run_smoke(self):
        result = subprocess.run(["zsh", str(SCRIPT)], cwd=ROOT, env=self.env, text=True, capture_output=True)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return result, calls

    def aws_mode(self):
        self.env.pop("AWS_ENDPOINT_URL", None)
        self.env.update({
            "SMOKE_MODE": "aws", "AWS_REGION": "us-west-2", "AWS_ACCOUNT_ID": "123456789012",
            "AWS_PARTITION": "aws", "AWS_ACCESS_KEY_ID": "session-key",
            "AWS_SECRET_ACCESS_KEY": "session-secret", "AWS_SESSION_TOKEN": "session-token",
            "ACK_NONPRODUCTION": "123456789012", "ACK_RETENTION_RISK": "I_UNDERSTAND",
        })

    def test_syntax(self):
        subprocess.run(["zsh", "-n", str(SCRIPT)], check=True)

    def test_local_isolated_full_flow(self):
        self.env.update({"AWS_PROFILE": "danger", "AWS_DEFAULT_PROFILE": "danger",
                         "AWS_ACCESS_KEY_ID": "real-key", "AWS_SECRET_ACCESS_KEY": "real-secret",
                         "AWS_SESSION_TOKEN": "real-token", "AWS_ENDPOINT_URL_S3": "https://example.com"})
        result, calls = self.run_smoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("DELETE ENFORCEMENT INCONCLUSIVE", result.stdout)
        self.assertTrue(calls)
        for call in calls:
            env, args = call["env"], call["args"]
            self.assertIsNone(env["AWS_PROFILE"])
            self.assertIsNone(env["AWS_DEFAULT_PROFILE"])
            self.assertIsNone(env["AWS_SESSION_TOKEN"])
            self.assertIsNone(env["AWS_ENDPOINT_URL_S3"])
            self.assertEqual((env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]), ("test", "test"))
            self.assertEqual((env["AWS_CONFIG_FILE"], env["AWS_SHARED_CREDENTIALS_FILE"]), ("/dev/null", "/dev/null"))
            self.assertEqual(env["AWS_EC2_METADATA_DISABLED"], "true")
            self.assertNotIn("--profile", args)
            self.assertEqual(args[args.index("--endpoint-url") + 1], "http://localhost:4566")
        state = json.loads(self.state.read_text())
        receipts = [v for k, v in state.items() if k.endswith(".jcs.json")]
        self.assertEqual(len(receipts), 2)
        import base64
        raw = base64.b64decode(receipts[0]["body"])
        receipt = json.loads(raw)
        self.assertEqual(raw, rfc8785.dumps(receipt))
        self.assertEqual(receipt["principal_arn"], "arn:aws:sts::000000000000:assumed-role/test/session")
        self.assertEqual(receipts[0]["body"], receipts[1]["body"])

    def test_target_guards_before_any_write(self):
        cases = [
            ("missing-mode", {"SMOKE_MODE": ""}),
            ("missing-bucket", {"WORM_BUCKET": ""}),
            ("invalid-retention", {"WORM_RETENTION_DAYS": "36501"}),
            ("missing-endpoint", {"AWS_ENDPOINT_URL": ""}),
            ("remote-endpoint", {"AWS_ENDPOINT_URL": "http://localhost:4566.example.com"}),
            ("path-endpoint", {"AWS_ENDPOINT_URL": "http://localhost:4566/"}),
        ]
        for name, changes in cases:
            with self.subTest(name=name):
                old = self.env.copy()
                self.env.update(changes)
                result, calls = self.run_smoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(calls, [])
                self.env = old

    def test_aws_guards_and_config_endpoints(self):
        self.aws_mode()
        cases = [
            ("account", {"AWS_ACCOUNT_ID": ""}),
            ("region", {"AWS_REGION": ""}),
            ("partition", {"AWS_PARTITION": ""}),
            ("invalid-region", {"AWS_REGION": "us-west-2.example.com"}),
            ("foreign-function", {"VERIFIER_FN": "arn:aws:lambda:us-west-2:999999999999:function:other"}),
            ("bucket-arn", {"WORM_BUCKET": "arn:aws:s3:us-west-2:999999999999:accesspoint/other"}),
            ("token", {"AWS_SESSION_TOKEN": ""}),
            ("ack-account", {"ACK_NONPRODUCTION": "yes"}),
            ("ack-retention", {"ACK_RETENTION_RISK": ""}),
            ("endpoint", {"AWS_ENDPOINT_URL": "https://example.com"}),
            ("service-endpoint", {"AWS_ENDPOINT_URL_S3": "https://example.com"}),
        ]
        for name, changes in cases:
            with self.subTest(name=name):
                old = self.env.copy()
                self.env.update(changes)
                result, calls = self.run_smoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(calls, [])
                self.env = old
        for config in ("[profile x]\nendpoint_url = https://example.com\n",
                       "[services custom]\ns3 =\n  endpoint_url = https://example.com\n",
                       "not a valid config"):
            self.config.write_text(config)
            self.env["AWS_CONFIG_FILE"] = str(self.config)
            result, calls = self.run_smoke()
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(calls, [])

    def test_aws_identity_must_match_before_write(self):
        self.aws_mode()
        for changes in ({"FAKE_ACCOUNT": "999999999999"}, {"FAKE_PARTITION": "aws-cn"}):
            with self.subTest(changes=changes):
                self.env.update(changes)
                result, calls = self.run_smoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual([c["args"][:2] for c in calls], [["sts", "get-caller-identity"]])
                self.log.unlink()
                for key in changes:
                    self.env.pop(key)

    def test_local_identity_must_match_before_write(self):
        for changes in ({"FAKE_ACCOUNT": "123456789012"}, {"FAKE_PARTITION": "aws-cn"}):
            with self.subTest(changes=changes):
                self.env.update(changes)
                result, calls = self.run_smoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual([c["args"][:2] for c in calls], [["sts", "get-caller-identity"]])
                self.log.unlink()
                for key in changes:
                    self.env.pop(key)

    def test_aws_valid_session_credentials(self):
        self.aws_mode()
        self.env.update({"AWS_PROFILE": "ignored", "AWS_DEFAULT_PROFILE": "ignored"})
        result, calls = self.run_smoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for call in calls:
            self.assertNotIn("--endpoint-url", call["args"])
            self.assertIsNone(call["env"]["AWS_PROFILE"])
            self.assertEqual(call["env"]["AWS_SESSION_TOKEN"], "session-token")
            if call["args"][0] == "s3api":
                index = call["args"].index("--expected-bucket-owner")
                self.assertEqual(call["args"][index + 1], "123456789012")

    def test_parity_and_delete_errors_fail_closed(self):
        for fault in ("raw-checksum", "receipt-checksum", "receipt-version", "receipt-lock", "delete-invalid"):
            with self.subTest(fault=fault):
                self.env["FAKE_FAULT"] = fault
                result, calls = self.run_smoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("DELETE ENFORCEMENT INCONCLUSIVE", result.stdout)
                if fault == "raw-checksum":
                    self.assertEqual(sum(c["args"][:2] == ["s3api", "put-object"] for c in calls), 1)
                self.log.unlink(missing_ok=True)
                self.state.unlink(missing_ok=True)

    def test_installed_aws_cli_against_loopback(self):
        executable = shutil.which("aws", path=os.environ["PATH"])
        if not executable:
            self.skipTest("real AWS CLI not installed")
        version = subprocess.run([executable, "--version"], text=True, capture_output=True, check=True)
        if not (version.stdout + version.stderr).startswith("aws-cli/2."):
            self.skipTest("AWS CLI v2 is required")
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                requests.append(("sts", self.headers.get("Authorization", "")))
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                data = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                        b'<GetCallerIdentityResult><Arn>arn:aws:sts::000000000000:assumed-role/test/session</Arn>'
                        b'<UserId>id</UserId><Account>000000000000</Account></GetCallerIdentityResult>'
                        b'<ResponseMetadata><RequestId>test</RequestId></ResponseMetadata></GetCallerIdentityResponse>')
                self.send_response(200)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                requests.append(("put", self.headers.get("Authorization", "")))
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                data = b"<Error><Code>AccessDenied</Code><Message>test</Message></Error>"
                self.send_response(403)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        try:
            server = ThreadingHTTPServer(("127.0.0.1", 4566), Handler)
        except OSError:
            self.skipTest("loopback port 4566 is unavailable")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.env["PATH"] = os.environ["PATH"]
            self.env["AWS_ENDPOINT_URL"] = "http://127.0.0.1:4566"
            self.env["AWS_PROFILE"] = "must-not-be-used"
            self.env["AWS_ACCESS_KEY_ID"] = "must-not-be-used"
            self.env["AWS_SECRET_ACCESS_KEY"] = "must-not-be-used"
            result, _ = self.run_smoke()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("IDENTITY_OK", result.stdout, result.stdout + result.stderr)
        self.assertEqual([kind for kind, _ in requests], ["sts", "put"])
        self.assertTrue(all("Credential=test/" in authorization for _, authorization in requests))

    def test_installed_aws_cli_v2_supports_required_options(self):
        executable = shutil.which("aws", path=os.environ["PATH"])
        if not executable:
            self.skipTest("real AWS CLI not installed")
        version = subprocess.run([executable, "--version"], text=True, capture_output=True, check=True)
        if not (version.stdout + version.stderr).startswith("aws-cli/2."):
            self.skipTest("AWS CLI v2 is required")
        for args in (
            ["s3api", "put-object", "--expected-bucket-owner", "123456789012", "--checksum-algorithm", "SHA256"],
            ["s3api", "head-object", "--expected-bucket-owner", "123456789012", "--checksum-mode", "ENABLED"],
            ["s3api", "delete-object", "--expected-bucket-owner", "123456789012"],
        ):
            with self.subTest(command=args[:2]):
                result = subprocess.run([executable, *args, "--no-cli-pager", "--generate-cli-skeleton", "input"],
                                        env=self.env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
        env = self.env | {"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
                          "AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1",
                          "NO_PROXY": "*"}
        result = subprocess.run(
            [executable, "lambda", "invoke", "--function-name", "test", "--region", "us-west-2",
             "--endpoint-url", "http://127.0.0.1:0", "--cli-binary-format", "raw-in-base64-out",
             "--payload", "{}", "--no-cli-pager", "/dev/null"], env=env, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not connect to the endpoint URL", result.stderr)


if __name__ == "__main__":
    unittest.main()
