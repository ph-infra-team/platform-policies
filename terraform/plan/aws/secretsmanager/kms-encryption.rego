package aws.secretsmanager.kms_encryption

# Purpose:
# Enforce customer-managed KMS encryption for AWS Secrets Manager secrets.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Secrets Manager secrets must use a customer-managed KMS key.
# - Default AWS-managed encryption is not sufficient for enterprise secrets.
# - Secrets without kms_key_id are denied.
#
# Note:
# This policy validates secret encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  secret := input.resource_changes[_]
  secret.type == "aws_secretsmanager_secret"
  secret.mode == "managed"
  not is_delete(secret)

  kms_key_id := object.get(secret.change.after, "kms_key_id", "")

  kms_key_id == ""

  msg := sprintf(
    "aws_secretsmanager_secret.%s must define kms_key_id using a customer-managed KMS key.",
    [secret.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}