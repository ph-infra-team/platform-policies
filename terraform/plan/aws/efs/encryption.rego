package aws.efs.encryption

# Purpose:
# Enforce encryption standards for Amazon EFS file systems.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EFS file systems must enable encryption at rest.
# - EFS file systems must use a customer-managed KMS key.
#
# Note:
# This policy validates EFS encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  efs := input.resource_changes[_]
  efs.type == "aws_efs_file_system"
  efs.mode == "managed"
  not is_delete(efs)

  encrypted := object.get(efs.change.after, "encrypted", false)

  encrypted != true

  msg := sprintf(
    "aws_efs_file_system.%s must set encrypted = true.",
    [efs.name],
  )
}

deny[msg] {
  efs := input.resource_changes[_]
  efs.type == "aws_efs_file_system"
  efs.mode == "managed"
  not is_delete(efs)

  kms_key_id := object.get(efs.change.after, "kms_key_id", "")

  kms_key_id == ""

  msg := sprintf(
    "aws_efs_file_system.%s must define kms_key_id using a customer-managed KMS key.",
    [efs.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}