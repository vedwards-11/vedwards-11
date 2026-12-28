import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(shutil.which("zsh") and shutil.which("jq"), "zsh and jq required")
class CommercialPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        fake_aws = Path(self.temp.name) / "aws"
        fake_aws.write_text("""#!/bin/sh
case "$*" in
  *"--profile aws-project-us-east-2 --region us-east-2 sts get-caller-identity"*)
    printf '{"Account":"123456789012","Arn":"%s"}\\n' "$TEST_ARN" ;;
  *"--profile aws-project-us-east-2 --region us-east-2 s3api get-bucket-location"*)
    printf '%s\\n' "$TEST_LOCATION" ;;
  *) exit 1 ;;
esac
""")
        fake_aws.chmod(0o700)
        self.env = {
            **os.environ,
            "PATH": self.temp.name + os.pathsep + os.environ["PATH"],
            "QDM001_ACCOUNT": "123456789012",
            "QDM001_BUCKET_OWNER": "123456789012",
            "QDM001_BUCKET": "test-bucket",
            "TEST_ARN": "arn:aws:iam::123456789012:user/test",
            "TEST_LOCATION": "us-east-2",
        }

    def run_check(self):
        return subprocess.run(
            ["zsh", str(Path(__file__).with_name("check_qdm001_commercial.zsh"))],
            env=self.env, capture_output=True, text=True,
        )

    def test_correct_partition_and_region_pass(self):
        self.assertEqual(self.run_check().returncode, 0)

    def test_wrong_partition_or_region_fails(self):
        self.env["TEST_ARN"] = "arn:aws-us-gov:iam::123456789012:user/test"
        self.assertNotEqual(self.run_check().returncode, 0)
        self.env["TEST_ARN"] = "arn:aws:iam::123456789012:user/test"
        self.env["TEST_LOCATION"] = "us-gov-west-1"
        self.assertNotEqual(self.run_check().returncode, 0)


if __name__ == "__main__":
    unittest.main()
