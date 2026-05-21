package aws.kms.deletion_window

# Purpose:
# Enforce safe KMS key deletion window.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# Customer-managed KMS keys must use an approved deletion window.
#
# Standard:
# - Minimum: 7 days
# - Maximum: 30 days
#
# Why:
# A safe deletion window helps prevent accidental or malicious destruction
# of encryption keys protecting enterprise data.

min_deletion_window_days := 7
max_deletion_window_days := 30

deny[msg] {
  key := input.resource_changes[_]
  key.type == "aws_kms_key"
  key.mode == "managed"
  not is_delete(key)

  days := object.get(key.change.after, "deletion_window_in_days", 0)

  days < min_deletion_window_days

  msg := sprintf(
    "aws_kms_key.%s deletion_window_in_days must be at least %d days.",
    [key.name, min_deletion_window_days],
  )
}

deny[msg] {
  key := input.resource_changes[_]
  key.type == "aws_kms_key"
  key.mode == "managed"
  not is_delete(key)

  days := object.get(key.change.after, "deletion_window_in_days", 0)

  days > max_deletion_window_days

  msg := sprintf(
    "aws_kms_key.%s deletion_window_in_days must not exceed %d days.",
    [key.name, max_deletion_window_days],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}