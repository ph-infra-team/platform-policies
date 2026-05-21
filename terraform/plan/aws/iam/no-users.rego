package aws.iam.no_users

# Purpose:
# Prevent creation of long-lived IAM users and access keys.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# Workloads and automation should use IAM roles, federation, OIDC,
# instance profiles, or short-lived credentials.
#
# Disallowed:
# - aws_iam_user
# - aws_iam_access_key
# - aws_iam_user_login_profile
# - aws_iam_user_policy
# - aws_iam_user_policy_attachment

disallowed_user_resource_types := {
  "aws_iam_user",
  "aws_iam_access_key",
  "aws_iam_user_login_profile",
  "aws_iam_user_policy",
  "aws_iam_user_policy_attachment",
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  disallowed_user_resource_types[resource.type]

  msg := sprintf(
    "%s.%s is not allowed. Use IAM roles, federation, or short-lived credentials instead.",
    [resource.type, resource.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}