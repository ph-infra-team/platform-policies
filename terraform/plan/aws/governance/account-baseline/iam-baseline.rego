package aws.governance.account_baseline.iam_baseline

# Purpose:
# Enforce account-level IAM baseline governance.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Account baseline plans must not create IAM users.
# - Account baseline plans must configure an account password policy.
# - Password policy must meet minimum enterprise complexity standards.
#
# Note:
# This policy applies to AWS account baseline/foundation repositories.
# Workload IAM least-privilege checks are enforced separately under aws.iam policies.

deny[msg] {
  user := input.resource_changes[_]
  user.type == "aws_iam_user"
  user.mode == "managed"
  not is_delete(user)

  msg := sprintf(
    "aws_iam_user.%s must not be created in account baseline. Use federated identity and IAM roles.",
    [user.name],
  )
}

password_policy_exists {
  policy := input.resource_changes[_]
  policy.type == "aws_iam_account_password_policy"
  policy.mode == "managed"
  not is_delete(policy)
}

deny[msg] {
  account_baseline_plan
  not password_policy_exists

  msg := "Account baseline must configure aws_iam_account_password_policy."
}

deny[msg] {
  policy := input.resource_changes[_]
  policy.type == "aws_iam_account_password_policy"
  policy.mode == "managed"
  not is_delete(policy)

  minimum_password_length := object.get(policy.change.after, "minimum_password_length", 0)

  minimum_password_length < 14

  msg := sprintf(
    "aws_iam_account_password_policy.%s must set minimum_password_length to at least 14.",
    [policy.name],
  )
}

deny[msg] {
  policy := input.resource_changes[_]
  policy.type == "aws_iam_account_password_policy"
  policy.mode == "managed"
  not is_delete(policy)

  require_symbols := object.get(policy.change.after, "require_symbols", false)
  require_numbers := object.get(policy.change.after, "require_numbers", false)
  require_uppercase_characters := object.get(policy.change.after, "require_uppercase_characters", false)
  require_lowercase_characters := object.get(policy.change.after, "require_lowercase_characters", false)

  not all_complexity_enabled(require_symbols, require_numbers, require_uppercase_characters, require_lowercase_characters)

  msg := sprintf(
    "aws_iam_account_password_policy.%s must require symbols, numbers, uppercase, and lowercase characters.",
    [policy.name],
  )
}

all_complexity_enabled(require_symbols, require_numbers, require_uppercase_characters, require_lowercase_characters) {
  require_symbols == true
  require_numbers == true
  require_uppercase_characters == true
  require_lowercase_characters == true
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
