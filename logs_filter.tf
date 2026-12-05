locals {
  alarm_filter_pattern = "{ ($.eventName = \"CreateAccessKey\") || ($.eventName = \"ConsoleLogin\") || (($.userIdentity.type = \"Root\") && ($.eventType != \"AwsServiceEvent\")) || ($.userIdentity.accessKeyId = \"AKIA*\") }"
}

resource "aws_lambda_permission" "logs" {
  statement_id   = "AllowCloudWatchLogs"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.notifier.function_name
  principal      = "logs.amazonaws.com"
  source_arn     = "${aws_cloudwatch_log_group.trail.arn}:*"
  source_account = local.account_id
}

resource "aws_cloudwatch_log_subscription_filter" "alarm" {
  name            = "${var.name_prefix}-alarm"
  log_group_name  = aws_cloudwatch_log_group.trail.name
  filter_pattern  = local.alarm_filter_pattern
  destination_arn = aws_lambda_function.notifier.arn

  depends_on = [aws_lambda_permission.logs]
}
