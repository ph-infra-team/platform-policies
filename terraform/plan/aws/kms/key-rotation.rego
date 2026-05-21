package aws.kms.key_rotation

# Purpose:
# Enforce automatic key rotation for customer-managed AWS KMS keys.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# Customer-managed KMS keys must enable automatic key rotation.
#
# Applies to:
# - aws_kms_key
#
# Why:
# KMS key rotation supports security hygiene, compliance requirements,
# and reduces long-term cryptographic exposure.

deny[msg] {
  key := input.resource_changes[_]
  key.type == "aws_kms_key"
  key.mode == "managed"
  not is_delete(key)

  enabled := object.get(key.change.after, "enable_key_rotation", false)

  not enabled

  msg := sprintf(
    "aws_kms_key.%s must set enable_key_rotation=true.",
    [key.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}