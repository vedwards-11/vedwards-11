mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
      arn        = "arn:aws:sts::123456789012:assumed-role/ci/test"
      user_id    = "TEST"
    }
  }
  mock_data "aws_partition" {
    defaults = {
      partition  = "aws"
      dns_suffix = "amazonaws.com"
    }
  }
  mock_data "aws_region" {
    defaults = { name = "us-west-2" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

variables {
  aws_region          = "us-west-2"
  expected_account_id = "123456789012"
  expected_partition  = "aws"
  bucket_name         = "isolated-worm-smoke-test"
  worm_lock_mode      = "GOVERNANCE"
  worm_retention_days = 1
  lambda_zip_path     = "versions.tf"
}

run "safe_plan" {
  command = plan

  assert {
    condition     = aws_s3_bucket.worm.force_destroy == false && aws_s3_bucket.worm.object_lock_enabled
    error_message = "The bucket must have Object Lock and must not be force destroyed."
  }
  assert {
    condition     = aws_s3_bucket_versioning.worm.versioning_configuration[0].status == "Enabled"
    error_message = "Bucket versioning must be enabled."
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.worm.rule[0].default_retention[0].mode == "GOVERNANCE" && aws_s3_bucket_object_lock_configuration.worm.rule[0].default_retention[0].days == 1
    error_message = "Bucket retention must use the requested mode and duration."
  }
  assert {
    condition     = aws_dynamodb_table.replay.hash_key == "session_id" && aws_lambda_function.verifier.function_name == "ctrl-sbx-03-jcs-worm-verifier"
    error_message = "The replay table and function must match the smoke contract."
  }
  assert {
    condition     = aws_iam_role_policy.telemetry.name == "CTRL-SBX-WORM-TelemetryAccess"
    error_message = "The telemetry role must have the requested policy name."
  }
  assert {
    condition     = one(one(data.aws_iam_policy_document.lambda_trust.statement).principals).identifiers == toset(["lambda.amazonaws.com"])
    error_message = "The AWS Lambda trust principal must use the commercial partition DNS suffix."
  }
}

run "china_lambda_trust" {
  command = plan
  variables {
    aws_region         = "cn-north-1"
    expected_partition = "aws-cn"
  }
  override_data {
    target = data.aws_partition.current
    values = {
      partition  = "aws-cn"
      dns_suffix = "amazonaws.com.cn"
    }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "123456789012"
      arn        = "arn:aws-cn:sts::123456789012:assumed-role/ci/test"
    }
  }
  override_data {
    target = data.aws_region.current
    values = { name = "cn-north-1" }
  }
  assert {
    condition     = one(one(data.aws_iam_policy_document.lambda_trust.statement).principals).identifiers == toset(["lambda.amazonaws.com.cn"])
    error_message = "The China Lambda trust principal must use the China partition DNS suffix."
  }
}

run "wrong_account" {
  command = plan
  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "999999999999"
      arn        = "arn:aws:sts::999999999999:assumed-role/ci/test"
    }
  }
  expect_failures = [terraform_data.target_guard]
}

run "wrong_partition" {
  command = plan
  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "123456789012"
      arn        = "arn:aws-us-gov:sts::123456789012:assumed-role/ci/test"
    }
  }
  expect_failures = [terraform_data.target_guard]
}

run "wrong_region" {
  command = plan
  override_data {
    target = data.aws_region.current
    values = { name = "us-east-1" }
  }
  expect_failures = [terraform_data.target_guard]
}

run "invalid_bucket" {
  command = plan
  variables {
    bucket_name = "Bad_Bucket"
  }
  expect_failures = [var.bucket_name]
}

run "invalid_retention" {
  command = plan
  variables {
    worm_retention_days = 0.5
  }
  expect_failures = [var.worm_retention_days]
}

run "missing_zip" {
  command = plan
  variables {
    lambda_zip_path = "missing-deployment.zip"
  }
  expect_failures = [var.lambda_zip_path]
}

run "localstack_plan" {
  command = plan
  variables {
    localstack_endpoint = "http://localhost:4566"
  }

  assert {
    condition     = aws_s3_bucket.worm.force_destroy == false
    error_message = "LocalStack must not change bucket destruction safety."
  }
}

run "reject_remote_endpoint" {
  command = plan
  variables {
    localstack_endpoint = "http://example.com:4566"
  }
  expect_failures = [var.localstack_endpoint]
}
