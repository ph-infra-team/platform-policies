package modules.source.aws.no_hardcoded_arns

# Purpose:
# Prevent hardcoded AWS ARNs inside Terraform module source code.
#
# Scope:
# Terraform module source validation.
#
# Enterprise rules:
# - Modules must not hardcode AWS ARNs.
# - ARNs must come from variables, data sources, or caller inputs.
#
# Note:
# Hardcoded ARNs make modules account-specific and break reuse across
# accounts, regions, and environments.

deny[msg] {
  value := walk_values(input)[_]
  is_string(value)

  regex.match(`arn:aws[a-zA-Z-]*:[^"'\s]+`, value)

  msg := sprintf(
    "Terraform module contains hardcoded AWS ARN '%s'. Use variables or data sources instead.",
    [value],
  )
}

walk_values(x) := values {
  values := [v | walk(x, [_path, v])]
}