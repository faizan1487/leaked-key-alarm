data "archive_file" "notifier" {
  type        = "zip"
  source_dir  = "${path.module}/lambda"
  excludes    = ["__pycache__"]
  output_path = "${path.module}/build/notifier.zip"
}

resource "aws_cloudwatch_log_group" "notifier" {
  name              = "/aws/lambda/${var.name_prefix}-notifier"
  retention_in_days = 14
}

resource "aws_lambda_function" "notifier" {
  function_name    = "${var.name_prefix}-notifier"
  role             = aws_iam_role.notifier.arn
  runtime          = "python3.12"
  architectures    = ["arm64"]
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.notifier.output_path
  source_code_hash = data.archive_file.notifier.output_base64sha256
  memory_size      = 128
  timeout          = 15

  environment {
    variables = {
      TOPIC_ARN         = aws_sns_topic.alerts.arn
      AUTO_REMEDIATE    = tostring(var.auto_remediate)
      ALLOW_LIST        = jsonencode(var.allow_list)
      AUTO_DISABLE_AKIA = tostring(var.auto_disable_akia)
      ALLOWED_AKIA_KEYS = jsonencode(var.allowed_akia_keys)
    }
  }

  depends_on = [aws_cloudwatch_log_group.notifier, aws_iam_role_policy.notifier]
}

resource "aws_lambda_function_event_invoke_config" "notifier" {
  function_name                = aws_lambda_function.notifier.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}
