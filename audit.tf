resource "aws_cloudwatch_log_group" "key_audit" {
  name              = "/aws/lambda/${var.name_prefix}-key-audit"
  retention_in_days = 14
}

resource "aws_iam_role" "key_audit" {
  name               = "${var.name_prefix}-key-audit"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "key_audit" {
  statement {
    sid       = "ListUsersAndRootKeyFlag"
    actions   = ["iam:ListUsers", "iam:GetAccountSummary"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadUserKeys"
    actions   = ["iam:ListAccessKeys", "iam:GetAccessKeyLastUsed"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/*"]
  }

  statement {
    sid       = "PublishReport"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.key_audit.arn}:*"]
  }
}

resource "aws_iam_role_policy" "key_audit" {
  name   = "read-only-key-audit"
  role   = aws_iam_role.key_audit.id
  policy = data.aws_iam_policy_document.key_audit.json
}

resource "aws_lambda_function" "key_audit" {
  function_name    = "${var.name_prefix}-key-audit"
  role             = aws_iam_role.key_audit.arn
  runtime          = "python3.12"
  architectures    = ["arm64"]
  handler          = "key_audit.lambda_handler"
  filename         = data.archive_file.notifier.output_path
  source_code_hash = data.archive_file.notifier.output_base64sha256
  memory_size      = 128
  timeout          = 60

  environment {
    variables = {
      TOPIC_ARN         = aws_sns_topic.alerts.arn
      ALLOWED_AKIA_KEYS = jsonencode(var.allowed_akia_keys)
    }
  }

  depends_on = [aws_cloudwatch_log_group.key_audit, aws_iam_role_policy.key_audit]
}

data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "key_audit_scheduler" {
  name               = "${var.name_prefix}-key-audit-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

data "aws_iam_policy_document" "key_audit_scheduler" {
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.key_audit.arn]
  }
}

resource "aws_iam_role_policy" "key_audit_scheduler" {
  name   = "invoke-key-audit"
  role   = aws_iam_role.key_audit_scheduler.id
  policy = data.aws_iam_policy_document.key_audit_scheduler.json
}

resource "aws_scheduler_schedule" "key_audit" {
  name                = "${var.name_prefix}-daily-key-audit"
  schedule_expression = var.key_audit_schedule

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.key_audit.arn
    role_arn = aws_iam_role.key_audit_scheduler.arn

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}
