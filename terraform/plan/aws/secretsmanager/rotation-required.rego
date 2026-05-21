package aws.secretsmanager.rotation_required

# Purpose:
# Enforce secret rotation standards for AWS Secrets Manager.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Secrets Manager secrets must have rotation enabled.
# - Rotation must be configured using aws_secretsmanager_secret_rotation.
# - Rotation interval must not exceed 90 days.
#
# Note:
# This baseline validates rotation configuration presence in the same Terraform plan.
# Existing shared secrets created by foundation stacks can be validated later using
# external data or inventory context.

maximum_rotation_days := 90

secret_exists {
  secret := input.resource_changes[_]
  secret.type == "aws_secretsmanager_secret"
  secret.mode == "managed"
  not is_delete(secret)
}

rotation_exists {
  rotation := input.resource_changes[_]
  rotation.type == "aws_secretsmanager_secret_rotation"
  rotation.mode == "managed"
  not is_delete(rotation)
}

deny[msg] {
  secret_exists
  not rotation_exists

  msg := "aws_secretsmanager_secret resources must have aws_secretsmanager_secret_rotation configured."
}

deny[msg] {
  rotation := input.resource_changes[_]
  rotation.type == "aws_secretsmanager_secret_rotation"
  rotation.mode == "managed"
  not is_delete(rotation)

  rotation_rules := object.get(rotation.change.after, "rotation_rules", [])

  count(rotation_rules) == 0

  msg := sprintf(
    "aws_secretsmanager_secret_rotation.%s must define rotation_rules.",
    [rotation.name],
  )
}

deny[msg] {
  rotation := input.resource_changes[_]
  rotation.type == "aws_secretsmanager_secret_rotation"
  rotation.mode == "managed"
  not is_delete(rotation)

  rotation_rules := object.get(rotation.change.after, "rotation_rules", [])
  count(rotation_rules) > 0

  automatically_after_days := object.get(rotation_rules[0], "automatically_after_days", 0)

  automatically_after_days <= 0

  msg := sprintf(
    "aws_secretsmanager_secret_rotation.%s must define rotation_rules.automatically_after_days greater than 0.",
    [rotation.name],
  )
}

deny[msg] {
  rotation := input.resource_changes[_]
  rotation.type == "aws_secretsmanager_secret_rotation"
  rotation.mode == "managed"
  not is_delete(rotation)

  rotation_rules := object.get(rotation.change.after, "rotation_rules", [])
  count(rotation_rules) > 0

  automatically_after_days := object.get(rotation_rules[0], "automatically_after_days", 0)

  automatically_after_days > maximum_rotation_days

  msg := sprintf(
    "aws_secretsmanager_secret_rotation.%s rotation interval must not exceed %d days.",
    [rotation.name, maximum_rotation_days],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}