package aws.governance.account_baseline.security_services_enabled

# Purpose:
# Enforce foundational AWS security service enablement.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Account baseline must enable GuardDuty.
# - Account baseline must enable Security Hub.
# - Account baseline should include AWS Config and CloudTrail through logging baseline policies.
#
# Note:
# Organization-level delegated admin and member-account enrollment can be enforced
# separately under governance/organizations policies.

guardduty_enabled {
  detector := input.resource_changes[_]
  detector.type == "aws_guardduty_detector"
  detector.mode == "managed"
  not is_delete(detector)

  enable := object.get(detector.change.after, "enable", false)
  enable == true
}

securityhub_enabled {
  account := input.resource_changes[_]
  account.type == "aws_securityhub_account"
  account.mode == "managed"
  not is_delete(account)
}

deny[msg] {
  account_baseline_plan
  not guardduty_enabled

  msg := "Account baseline must enable Amazon GuardDuty using aws_guardduty_detector with enable = true."
}

deny[msg] {
  account_baseline_plan
  not securityhub_enabled

  msg := "Account baseline must enable AWS Security Hub using aws_securityhub_account."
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
