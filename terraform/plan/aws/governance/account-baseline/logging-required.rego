package aws.governance.account_baseline.logging_required

# Purpose:
# Enforce foundational account logging controls.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Account baseline must include CloudTrail.
# - Account baseline must include AWS Config recorder.
# - Account baseline must include AWS Config delivery channel.
# - CloudTrail must be multi-region, encrypted, and log-file validation enabled.
#
# Note:
# Service-specific CloudTrail and AWS Config policies also exist separately.
# This account-baseline policy ensures required governance services are present
# in foundation/account-vending plans.

cloudtrail_exists {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)
}

config_recorder_exists {
  recorder := input.resource_changes[_]
  recorder.type == "aws_config_configuration_recorder"
  recorder.mode == "managed"
  not is_delete(recorder)
}

config_delivery_channel_exists {
  channel := input.resource_changes[_]
  channel.type == "aws_config_delivery_channel"
  channel.mode == "managed"
  not is_delete(channel)
}

deny[msg] {
  account_baseline_plan
  not cloudtrail_exists

  msg := "Account baseline must include aws_cloudtrail for account activity logging."
}

deny[msg] {
  account_baseline_plan
  not config_recorder_exists

  msg := "Account baseline must include aws_config_configuration_recorder."
}

deny[msg] {
  account_baseline_plan
  not config_delivery_channel_exists

  msg := "Account baseline must include aws_config_delivery_channel."
}

deny[msg] {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)

  is_multi_region_trail := object.get(trail.change.after, "is_multi_region_trail", false)

  is_multi_region_trail != true

  msg := sprintf(
    "aws_cloudtrail.%s in account baseline must set is_multi_region_trail = true.",
    [trail.name],
  )
}

deny[msg] {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)

  enable_log_file_validation := object.get(trail.change.after, "enable_log_file_validation", false)

  enable_log_file_validation != true

  msg := sprintf(
    "aws_cloudtrail.%s in account baseline must set enable_log_file_validation = true.",
    [trail.name],
  )
}

deny[msg] {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)

  kms_key_id := object.get(trail.change.after, "kms_key_id", "")

  kms_key_id == ""

  msg := sprintf(
    "aws_cloudtrail.%s in account baseline must define kms_key_id.",
    [trail.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

account_baseline_plan {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  account_baseline_resource_types[resource.type]
}

account_baseline_resource_types := {
  "aws_cloudtrail",
  "aws_config_configuration_recorder",
  "aws_config_delivery_channel",
  "aws_guardduty_detector",
  "aws_securityhub_account",
  "aws_iam_account_password_policy",
}
