output "bucket_name" {
  value = aws_s3_bucket.worm.id
}

output "verifier_function_name" {
  value = aws_lambda_function.verifier.function_name
}

output "replay_table_name" {
  value = aws_dynamodb_table.replay.name
}

output "telemetry_role_arn" {
  value = aws_iam_role.telemetry.arn
}
