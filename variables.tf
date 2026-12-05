variable "aws_region" {
  description = "Region to deploy in. This account is limited to ap-southeast-2 by an organization SCP."
  type        = string
  default     = "ap-southeast-2"
}

variable "aws_profile" {
  description = "Named AWS CLI profile to use. null = default credential chain (env vars, SSO, etc.)."
  type        = string
  default     = null
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "leaked-key-alarm"
}

variable "budget_limit_usd" {
  description = "Monthly cost budget in USD."
  type        = number
  default     = 5
}

variable "alert_email" {
  description = "Email address that receives security alarms and AWS Budgets alerts."
  type        = string
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail objects in S3."
  type        = number
  default     = 30
}

variable "trail_log_retention_days" {
  description = "Days to keep CloudTrail events in CloudWatch Logs (the copy the alarm filter reads)."
  type        = number
  default     = 7
}

variable "force_destroy_bucket" {
  description = "Allow terraform destroy to delete the CloudTrail bucket even when it still has logs."
  type        = bool
  default     = false
}

variable "auto_remediate" {
  description = "true: set new IAM user access keys to Inactive. false: dry run, the email only says what would happen."
  type        = bool
  default     = false
}

variable "allow_list" {
  description = "IAM user names whose new access keys are never deactivated (for example your own admin user)."
  type        = list(string)
  default     = []
}

variable "auto_disable_akia" {
  description = "true: set a permanent (AKIA) key to Inactive when it is used. false: dry run, the email only says what would happen."
  type        = bool
  default     = false
}

variable "allowed_akia_keys" {
  description = "Permanent access key IDs you keep on purpose. Their use is not alerted, and the daily check skips them."
  type        = list(string)
  default     = []
}

variable "key_audit_schedule" {
  description = "When the daily permanent-key check runs (EventBridge Scheduler expression, UTC)."
  type        = string
  default     = "cron(0 4 * * ? *)"
}
