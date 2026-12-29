variable "aws_region" {
  type        = string
  description = "Explicit AWS region for every resource."

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$", var.aws_region))
    error_message = "aws_region must be a valid AWS region identifier."
  }
}

variable "expected_account_id" {
  type        = string
  description = "Explicitly approved 12-digit account ID, including for LocalStack."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must contain exactly 12 digits."
  }
}

variable "expected_partition" {
  type        = string
  description = "Explicitly approved AWS partition, such as aws or aws-us-gov."

  validation {
    condition     = contains(["aws", "aws-us-gov", "aws-cn", "aws-iso", "aws-iso-b", "aws-iso-e", "aws-iso-f"], var.expected_partition)
    error_message = "expected_partition must be a recognized AWS partition."
  }
}

variable "bucket_name" {
  type        = string
  description = "Globally unique S3 bucket name dedicated to this pipeline."

  validation {
    condition = (
      length(var.bucket_name) >= 3 && length(var.bucket_name) <= 63 &&
      can(regex("^[a-z0-9][a-z0-9.-]*[a-z0-9]$", var.bucket_name)) &&
      !strcontains(var.bucket_name, "..") &&
      !can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", var.bucket_name)) &&
      !can(regex("^(xn--|sthree-|amzn-s3-demo-)", var.bucket_name)) &&
      !can(regex("(-s3alias|--ol-s3|\\.mrap|--x-s3|--table-s3)$", var.bucket_name))
    )
    error_message = "bucket_name must satisfy S3 general-purpose bucket naming rules."
  }
}

variable "worm_lock_mode" {
  type        = string
  description = "S3 default object lock mode: GOVERNANCE or COMPLIANCE."

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.worm_lock_mode)
    error_message = "worm_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "worm_retention_days" {
  type        = number
  description = "Positive whole number of days for the bucket's default retention."

  validation {
    condition     = var.worm_retention_days >= 1 && var.worm_retention_days <= 36500 && floor(var.worm_retention_days) == var.worm_retention_days
    error_message = "worm_retention_days must be a whole number between 1 and 36500."
  }
}

variable "lambda_zip_path" {
  type        = string
  description = "Path to a CI-built Lambda deployment ZIP, available before Terraform runs."

  validation {
    condition     = length(trimspace(var.lambda_zip_path)) > 0 && fileexists(var.lambda_zip_path)
    error_message = "lambda_zip_path must point to an existing deployment ZIP."
  }
}

variable "lambda_handler" {
  type        = string
  description = "Handler in the CI-supplied ZIP."
  default     = "verifier.lambda_handler"
}

variable "lambda_runtime" {
  type        = string
  description = "Lambda runtime matching the CI-supplied ZIP."
  default     = "python3.12"
}

variable "localstack_endpoint" {
  type        = string
  description = "LocalStack edge URL on loopback port 4566; null selects AWS and its normal credential chain."
  default     = null
  nullable    = true

  validation {
    condition     = var.localstack_endpoint == null ? true : contains(["http://localhost:4566", "http://127.0.0.1:4566"], var.localstack_endpoint)
    error_message = "localstack_endpoint must be null, http://localhost:4566, or http://127.0.0.1:4566."
  }
}
