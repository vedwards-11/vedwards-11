locals {
  is_localstack  = var.localstack_endpoint != null
  receipt_prefix = "sk-asset/ve-case/sandbox-telemetry"
  raw_prefix     = "sk-asset/ve-case/raw-streams"
  function_name  = "ctrl-sbx-03-jcs-worm-verifier"
}

provider "aws" {
  region                      = var.aws_region
  allowed_account_ids         = [var.expected_account_id]
  access_key                  = local.is_localstack ? "test" : null
  secret_key                  = local.is_localstack ? "test" : null
  skip_credentials_validation = local.is_localstack
  skip_metadata_api_check     = local.is_localstack
  s3_use_path_style           = local.is_localstack

  dynamic "endpoints" {
    for_each = local.is_localstack ? [var.localstack_endpoint] : []
    content {
      sts      = endpoints.value
      iam      = endpoints.value
      s3       = endpoints.value
      dynamodb = endpoints.value
      lambda   = endpoints.value
      logs     = endpoints.value
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

resource "terraform_data" "target_guard" {
  input = {
    account   = data.aws_caller_identity.current.account_id
    partition = data.aws_partition.current.partition
    region    = data.aws_region.current.name
    bucket    = var.bucket_name
  }

  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.expected_account_id
      error_message = "Authenticated account does not match expected_account_id."
    }
    precondition {
      condition     = data.aws_partition.current.partition == var.expected_partition && try(split(":", data.aws_caller_identity.current.arn)[1], "") == var.expected_partition
      error_message = "Authenticated identity and selected region must match expected_partition."
    }
    precondition {
      condition     = data.aws_region.current.name == var.aws_region
      error_message = "Provider region does not match aws_region."
    }
  }
}

resource "aws_s3_bucket" "worm" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  force_destroy       = false
  depends_on          = [terraform_data.target_guard]
}

resource "aws_s3_bucket_public_access_block" "worm" {
  bucket                  = aws_s3_bucket.worm.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "worm" {
  bucket = aws_s3_bucket.worm.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id
  rule {
    default_retention {
      mode = var.worm_lock_mode
      days = var.worm_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.worm]
}

resource "aws_dynamodb_table" "replay" {
  name         = "ctrl-sbx-03-worm-replay"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "session_id"
  attribute {
    name = "session_id"
    type = "S"
  }
  depends_on = [terraform_data.target_guard]
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.${data.aws_partition.current.dns_suffix}"]
    }
  }
}

resource "aws_iam_role" "verifier" {
  name               = "ctrl-sbx-03-worm-verifier"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
  depends_on         = [terraform_data.target_guard]
}

resource "aws_cloudwatch_log_group" "verifier" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = 30
  depends_on        = [terraform_data.target_guard]
}

data "aws_iam_policy_document" "verifier" {
  statement {
    actions = [
      "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention",
      "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
      "s3:PutObjectTagging", "s3:PutObjectVersionTagging"
    ]
    resources = ["${aws_s3_bucket.worm.arn}/${local.receipt_prefix}/*"]
  }
  statement {
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.worm.arn}/${local.raw_prefix}/*"]
  }
  statement {
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.replay.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.verifier.arn}:*"]
  }
}

resource "aws_iam_role_policy" "verifier" {
  name   = "CTRL-SBX-WORM-VerifierAccess"
  role   = aws_iam_role.verifier.id
  policy = data.aws_iam_policy_document.verifier.json
}

resource "aws_lambda_function" "verifier" {
  function_name    = local.function_name
  role             = aws_iam_role.verifier.arn
  filename         = var.lambda_zip_path
  source_code_hash = filebase64sha256(var.lambda_zip_path)
  handler          = var.lambda_handler
  runtime          = var.lambda_runtime
  timeout          = 30

  environment {
    variables = {
      BUCKET_NAME  = aws_s3_bucket.worm.id
      REPLAY_TABLE = aws_dynamodb_table.replay.name
    }
  }
  depends_on = [aws_iam_role_policy.verifier, aws_s3_bucket_object_lock_configuration.worm]
}

resource "aws_iam_role" "telemetry" {
  name               = "ctrl-sbx-worm-telemetry"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
  depends_on         = [terraform_data.target_guard]
}

data "aws_iam_policy_document" "telemetry" {
  statement {
    actions = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"]
    resources = [
      "${aws_s3_bucket.worm.arn}/${local.receipt_prefix}/*",
      "${aws_s3_bucket.worm.arn}/${local.raw_prefix}/*"
    ]
  }
}

resource "aws_iam_role_policy" "telemetry" {
  name   = "CTRL-SBX-WORM-TelemetryAccess"
  role   = aws_iam_role.telemetry.id
  policy = data.aws_iam_policy_document.telemetry.json
}
