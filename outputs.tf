output "lambda_function_name" {
  value = aws_lambda_function.notifier.function_name
}

output "cloudtrail_bucket" {
  value = aws_s3_bucket.trail.id
}

output "trail_arn" {
  value = aws_cloudtrail.this.arn
}

output "trail_log_group" {
  value = aws_cloudwatch_log_group.trail.name
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "key_audit_function_name" {
  value = aws_lambda_function.key_audit.function_name
}
