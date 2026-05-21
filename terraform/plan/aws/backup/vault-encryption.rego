package aws.backup.vault_encryption

# Purpose:
# Enforce encryption for AWS Backup vaults.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Backup vaults must use a customer-managed KMS key.
# - Backup vaults without kms_key_arn are denied.
#
# Note:
# This policy validates encryption configuration for backup vaults.
# KMS key rotation and key policy standards are enforced separately
# under aws.kms policies.

deny[msg] {
  vault := input.resource_changes[_]
  vault.type == "aws_backup_vault"
  vault.mode == "managed"
  not is_delete(vault)

  kms_key_arn := object.get(vault.change.after, "kms_key_arn", "")

  kms_key_arn == ""

  msg := sprintf(
    "aws_backup_vault.%s must define kms_key_arn using a customer-managed KMS key.",
    [vault.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}