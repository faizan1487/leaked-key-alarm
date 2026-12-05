data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "notifier" {
  name               = "${var.name_prefix}-notifier"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "notifier" {
  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.notifier.arn}:*"]
  }

  dynamic "statement" {
    for_each = var.auto_remediate || var.auto_disable_akia ? [1] : []
    content {
      sid       = "DeactivateUserKeys"
      actions   = ["iam:UpdateAccessKey"]
      resources = ["arn:${local.partition}:iam::${local.account_id}:user/*"]
    }
  }

  dynamic "statement" {
    for_each = (var.auto_remediate || var.auto_disable_akia) && length(var.allow_list) > 0 ? [1] : []
    content {
      sid     = "NeverTouchAllowList"
      effect  = "Deny"
      actions = ["iam:UpdateAccessKey"]
      resources = flatten([for u in var.allow_list : [
        "arn:${local.partition}:iam::${local.account_id}:user/${u}",
        "arn:${local.partition}:iam::${local.account_id}:user/*/${u}",
      ]])
    }
  }
}

resource "aws_iam_role_policy" "notifier" {
  name   = "least-privilege"
  role   = aws_iam_role.notifier.id
  policy = data.aws_iam_policy_document.notifier.json
}

data "aws_iam_policy_document" "cloudtrail_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

resource "aws_iam_role" "cloudtrail_logs" {
  name               = "${var.name_prefix}-cloudtrail-logs"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_assume.json
}

data "aws_iam_policy_document" "cloudtrail_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "cloudtrail_logs" {
  name   = "write-trail-log-group"
  role   = aws_iam_role.cloudtrail_logs.id
  policy = data.aws_iam_policy_document.cloudtrail_logs.json
}
