package modules.source.aws.no_hardcoded_account_ids

# Purpose:
# Prevent hardcoded AWS account IDs inside Terraform module source code.
#
# Scope:
# Terraform module source validation.
#
# Enterprise rules:
# - Modules must not hardcode 12-digit AWS account IDs.
# - Account IDs must come from data.aws_caller_identity, variables, or caller inputs.
#
# Note:
# Hardcoded account IDs make modules environment-specific and break
# enterprise reuse across dev, test, stage, prod, shared, and security accounts.

deny[msg] {
  value := walk_values(input)[_]
  is_string(value)

  regex.match(`(^|[^0-9])[0-9]{12}([^0-9]|$)`, value)

  msg := sprintf(
    "Terraform module contains hardcoded AWS account ID in value '%s'. Use data.aws_caller_identity or caller-provided variables instead.",
    [value],
  )
}

walk_values(x) := values {
  values := [v | walk(x, [_path, v])]
}