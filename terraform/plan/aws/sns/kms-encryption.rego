package aws.sns.kms_encryption

# Purpose:
# Enforce encryption standards for Amazon SNS topics.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - SNS topics must use server-side encryption.
# - SNS topics must use a customer-managed KMS key.
# - Unencrypted messaging topics are not allowed.
#
# Note:
# This policy validates SNS topic encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  topic := input.resource_changes[_]
  topic.type == "aws_sns_topic"
  topic.mode == "managed"
  not is_delete(topic)

  kms_master_key_id := object.get(topic.change.after, "kms_master_key_id", "")

  kms_master_key_id == ""

  msg := sprintf(
    "aws_sns_topic.%s must define kms_master_key_id using a customer-managed KMS key.",
    [topic.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}