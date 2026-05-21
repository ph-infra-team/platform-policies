package aws.cloudtrail.kms_encryption

# Purpose:
# Enforce KMS encryption for CloudTrail logs.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - CloudTrail must use a customer-managed KMS key.
# - Trails without kms_key_id are denied.
#
# Note:
# This policy validates that CloudTrail encryption is configured.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)

  kms_key_id := object.get(trail.change.after, "kms_key_id", "")

  kms_key_id == ""

  msg := sprintf(
    "aws_cloudtrail.%s must define kms_key_id for customer-managed KMS encryption.",
    [trail.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}