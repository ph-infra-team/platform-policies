package aws.securityhub.enabled

# Purpose:
# Enforce AWS Security Hub enablement.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Security Hub account must be enabled.
# - Security Hub standards subscriptions should be managed separately.
#
# Note:
# This policy validates account-level Security Hub enablement.
# Specific standards such as AWS Foundational Security Best Practices,
# CIS, and PCI can be enforced later through dedicated policies.

securityhub_account_exists {
  account := input.resource_changes[_]
  account.type == "aws_securityhub_account"
  account.mode == "managed"
  not is_delete(account)
}

deny[msg] {
  security_baseline_plan
  not securityhub_account_exists

  msg := "AWS Security Hub must be enabled using aws_securityhub_account."
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

security_baseline_plan {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  security_baseline_resource_types[resource.type]
}

security_baseline_resource_types := {
  "aws_securityhub_account",
  "aws_securityhub_standards_subscription",
  "aws_guardduty_detector",
  "aws_cloudtrail",
  "aws_config_configuration_recorder",
}
