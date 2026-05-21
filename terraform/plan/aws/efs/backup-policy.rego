package aws.efs.backup_policy

# Purpose:
# Enforce backup standards for Amazon EFS file systems.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EFS file systems must have backup policy enabled.
# - EFS backup policy must set status = ENABLED.
#
# Note:
# This policy validates native EFS backup policy configuration.
# Central AWS Backup plan coverage is enforced separately under aws.backup policies.

efs_file_system_exists {
  efs := input.resource_changes[_]
  efs.type == "aws_efs_file_system"
  efs.mode == "managed"
  not is_delete(efs)
}

efs_backup_policy_exists {
  policy := input.resource_changes[_]
  policy.type == "aws_efs_backup_policy"
  policy.mode == "managed"
  not is_delete(policy)
}

deny[msg] {
  efs_file_system_exists
  not efs_backup_policy_exists

  msg := "aws_efs_file_system resources must have aws_efs_backup_policy configured."
}

deny[msg] {
  policy := input.resource_changes[_]
  policy.type == "aws_efs_backup_policy"
  policy.mode == "managed"
  not is_delete(policy)

  backup_policy := object.get(policy.change.after, "backup_policy", [])

  count(backup_policy) == 0

  msg := sprintf(
    "aws_efs_backup_policy.%s must define backup_policy.",
    [policy.name],
  )
}

deny[msg] {
  policy := input.resource_changes[_]
  policy.type == "aws_efs_backup_policy"
  policy.mode == "managed"
  not is_delete(policy)

  backup_policy := object.get(policy.change.after, "backup_policy", [])
  count(backup_policy) > 0

  status := object.get(backup_policy[0], "status", "")

  status != "ENABLED"

  msg := sprintf(
    "aws_efs_backup_policy.%s must set backup_policy.status = ENABLED.",
    [policy.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}