# Isolated WORM smoke infrastructure

This directory provisions a dedicated object-lock-enabled bucket, replay table,
and verifier Lambda. It does not create S3 event notifications or Lambda
invoke permissions: the smoke script invokes the verifier directly.

## CI inputs

Terraform 1.5+ and AWS provider 5.100.0 are required. Supply every required
variable explicitly, for example via `TF_VAR_...`:

| Variable | Contract |
| --- | --- |
| `aws_region` | AWS region for all resources, e.g. `us-west-2`. |
| `expected_account_id` | Approved 12-digit authenticated account, no default. LocalStack typically returns `000000000000`. |
| `expected_partition` | Approved partition, e.g. `aws`; checked against both caller ARN and region. |
| `bucket_name` | Dedicated globally unique general-purpose bucket name. |
| `worm_lock_mode` | `GOVERNANCE` or `COMPLIANCE`. |
| `worm_retention_days` | Positive whole number of days, up to 36500. |
| `lambda_zip_path` | Path, relative to the Terraform working directory or absolute, to an existing CI-built deployment ZIP. Terraform never builds it. |
| `lambda_handler` | Optional; defaults to `verifier.lambda_handler`. |
| `lambda_runtime` | Optional; defaults to `python3.12`. Must match the supplied ZIP. |
| `localstack_endpoint` | Optional; exactly `http://localhost:4566` or `http://127.0.0.1:4566`. Omit for AWS; setting it explicitly selects LocalStack. |

AWS mode uses the standard AWS credential chain, not hardcoded credentials.
CI must set `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true` and remove custom endpoint
and proxy settings from its environment and AWS profile in AWS mode to avoid
unintended endpoints. Authenticate with the intended role before planning and
applying. The provider restricts the account and checks STS caller identity,
partition, and region before creating resources. These checks do not prove that
the account is an approved sandbox; CI must supply its independently approved
account and partition and protect those inputs. Never provide an untrusted
endpoint or proxy, since a spoofed STS service could misrepresent identity.

LocalStack mode configures S3, STS, IAM, Lambda, DynamoDB and CloudWatch Logs
at the same explicitly supplied endpoint, uses `test` credentials and path-style
S3, and still checks the returned caller account and partition. Avoid inherited
AWS session tokens and role/profile configuration in LocalStack CI. Set
`expected_account_id` to the account actually returned by that LocalStack
instance. Lambda execution also requires a LocalStack installation with Lambda
support and its own runtime/container prerequisites; LocalStack may not emulate
all AWS Object Lock and checksum behavior.

The ZIP must implement the smoke script's event and response contract, use
`BUCKET_NAME` and `REPLAY_TABLE`, and use `session_id` as the DynamoDB partition
key. IAM allows the verifier to read the receipt and raw-stream prefixes, tag
receipt versions, write replay claims and emit logs. The telemetry role is
trusted by the Lambda service and can read/write only those two object
prefixes; configure a telemetry Lambda to use that role as appropriate.

Run `terraform init`, `terraform validate`, and review `terraform plan` before
`terraform apply`. Outputs include the bucket, verifier, replay table and
telemetry role. Configure the smoke script's `WORM_BUCKET`, `AWS_REGION`,
`WORM_LOCK_MODE`, `WORM_RETENTION_DAYS`, and (for LocalStack)
`AWS_ENDPOINT_URL` to match.

## Retention and destruction

Object Lock and versioning apply to **both** prefixes by default. AWS does not
permit Object Lock to be disabled once enabled. Terraform never force-destroys
the bucket, including on LocalStack: versioned objects, delete markers, and
retained versions prevent bucket deletion. Compliance retention cannot be
bypassed; governance retention requires special authority to bypass. Plan for
retention, costs and separately authorized cleanup before applying. Destroying
the stack can remove the verifier and replay table while the bucket remains.

Mocked plan tests are available with Terraform 1.7+ via `terraform test`; they
do not establish AWS/LocalStack interoperability or verify the ZIP's behavior.
