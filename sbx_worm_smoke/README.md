# SBX WORM smoke verification

This is a synthetic integration test, not evidence of an actual sandbox
session. It uploads three generated streams and a canonical RFC 8785 receipt,
invokes the verifier directly, checks replay rejection, and attempts to
delete a retained version. No S3 notification is configured.
The verifier claims a session before tagging; a tagging failure leaves that
claim in place and requires an authorized operator to investigate before any
recovery. Re-invocation of that session is rejected.

The verifier, its tests, and Terraform configuration are in this directory.
The [CI workflow](../.github/workflows/sbx-worm-ci.yml) runs static checks and
unit tests before deploying into an isolated, disposable LocalStack container.
It packages the verifier with `rfc8785`, waits for Lambda readiness, collects
logs, and removes the container. Docker socket access is required for
LocalStack's Lambda executor; use an isolated runner.

## LocalStack

Use the workflow as the reference for provisioning, and see
[Terraform inputs](terraform/README.md). LocalStack requires a reachable Docker
daemon, Lambda container execution, and S3 Object Lock and checksum support.
The workflow uses a pinned LocalStack image; an emulator result is not proof of
AWS behavior. It never falls back to AWS when running the smoke script.

Install Python dependencies from `requirements.txt`, install zsh and AWS CLI
v2, and set `SMOKE_MODE=localstack`, `AWS_ENDPOINT_URL` to
`http://127.0.0.1:4566` or `http://localhost:4566`, and `WORM_BUCKET` to the
provisioned bucket before running `./sbx_worm_smoke/smoke_test_sbx_worm.zsh`
from the repository root. Match the retention variables to the Terraform
inputs. LocalStack and its network must be removed after the run.

## Controlled AWS validation

AWS execution is not enabled in CI. Before an opt-in run:

1. Select and independently approve a **non-production** account, partition,
   region, dedicated globally unique bucket and short-lived role session.
   Review the Terraform plan, IAM permissions, resource names and cost.
   Provision using those explicit values, a locally built Lambda package and
   no LocalStack endpoint; follow the Terraform README. Ensure Terraform and
   the AWS CLI cannot inherit endpoint or proxy overrides.
2. Set `SMOKE_MODE=aws`, `AWS_ACCOUNT_ID`, `AWS_PARTITION`, `AWS_REGION`,
   `WORM_BUCKET`, `WORM_LOCK_MODE` and `WORM_RETENTION_DAYS` to the approved
   values. Supply short-lived `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
   and `AWS_SESSION_TOKEN`, set `ACK_NONPRODUCTION` to the approved account
   ID, and set `ACK_RETENTION_RISK=I_UNDERSTAND`. The script checks identity
   before writing. These acknowledgements are not independent proof that an
   account is non-production.
3. Ensure the test caller can delete an otherwise unlocked object version but
   has no governance-bypass permission. An AccessDenied response alone can
   also result from IAM or bucket policy, so it is not conclusive proof of
   Object Lock enforcement. Review the locked version's metadata and policy
   separately. Test GOVERNANCE and COMPLIANCE in separate approved runs.
4. Record the test outcome, retained object versions and replay claim. Plan
   retention, charges and authorized cleanup in advance: compliance-mode
   versions cannot be removed before expiry. Terraform does not force-delete
   the bucket, and destroying the stack can remove the replay table before
   retained objects expire.

The script writes synthetic objects and a persistent replay claim; its local
temporary-file cleanup is not AWS resource cleanup.
