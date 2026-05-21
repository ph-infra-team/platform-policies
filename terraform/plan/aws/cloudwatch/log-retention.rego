package aws.cloudwatch.log_retention

# Purpose:
# Enforce CloudWatch Log Group retention standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Every CloudWatch Log Group must define retention_in_days.
# - Retention must be at least 90 days.
# - Indefinite retention is not allowed unless explicitly approved later.
#
# Note:
# This baseline supports auditability, cost control, and compliance.
# Environment-specific retention standards can be added later.

minimum_retention_days := 90

deny[msg] {
  log_group := input.resource_changes[_]
  log_group.type == "aws_cloudwatch_log_group"
  log_group.mode == "managed"
  not is_delete(log_group)

  retention := object.get(log_group.change.after, "retention_in_days", 0)

  retention == 0

  msg := sprintf(
    "aws_cloudwatch_log_group.%s must define retention_in_days. Minimum required retention is %d days.",
    [log_group.name, minimum_retention_days],
  )
}

deny[msg] {
  log_group := input.resource_changes[_]
  log_group.type == "aws_cloudwatch_log_group"
  log_group.mode == "managed"
  not is_delete(log_group)

  retention := object.get(log_group.change.after, "retention_in_days", 0)

  retention > 0
  retention < minimum_retention_days

  msg := sprintf(
    "aws_cloudwatch_log_group.%s retention_in_days must be at least %d days.",
    [log_group.name, minimum_retention_days],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}