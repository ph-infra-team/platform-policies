package live.source.aws.no_hardcoded_arns

# Purpose:
# Prevent hardcoded AWS ARNs inside Terraform live repositories.
#
# Scope:
# Terraform live source validation.
#
# Enterprise rules:
# - Live repositories must not hardcode AWS ARNs.
# - ARNs should come from variables, data sources, remote state, or module outputs.
#
# Note:
# Hardcoded ARNs create account coupling and break promotion across dev, test,
# stage, and prod environments.

deny[msg] {
  value := walk_values(input)[_]
  is_string(value)

  regex.match(`arn:aws[a-zA-Z-]*:[^"'\s]+`, value)

  msg := sprintf(
    "Terraform live repo contains hardcoded AWS ARN '%s'. Use variables, data sources, remote state, or module outputs instead.",
    [value],
  )
}

walk_values(x) := values {
  values := [v | walk(x, [_path, v])]
}