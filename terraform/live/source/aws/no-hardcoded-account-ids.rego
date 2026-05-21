package live.source.aws.no_hardcoded_account_ids

# Purpose:
# Prevent hardcoded AWS account IDs inside Terraform live repositories.
#
# Scope:
# Terraform live source validation.
#
# Enterprise rules:
# - Live repositories must not hardcode 12-digit AWS account IDs.
# - Account IDs should come from data.aws_caller_identity, variables, or remote state.
#
# Note:
# Hardcoded account IDs make live repositories difficult to promote across
# environments and accounts.

deny[msg] {
  value := walk_values(input)[_]
  is_string(value)

  regex.match(`(^|[^0-9])[0-9]{12}([^0-9]|$)`, value)

  msg := sprintf(
    "Terraform live repo contains hardcoded AWS account ID in value '%s'. Use data.aws_caller_identity, variables, or remote state instead.",
    [value],
  )
}

walk_values(x) := values {
  values := [v | walk(x, [_path, v])]
}