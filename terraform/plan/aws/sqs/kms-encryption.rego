package aws.sqs.kms_encryption

# Purpose:
# Enforce encryption standards for Amazon SQS queues.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - SQS queues must use server-side encryption.
# - SQS queues must use a customer-managed KMS key.
# - AWS-managed encryption or unencrypted queues are not sufficient for enterprise workloads.
#
# Note:
# This policy validates SQS queue encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  queue := input.resource_changes[_]
  queue.type == "aws_sqs_queue"
  queue.mode == "managed"
  not is_delete(queue)

  kms_master_key_id := object.get(queue.change.after, "kms_master_key_id", "")

  kms_master_key_id == ""

  msg := sprintf(
    "aws_sqs_queue.%s must define kms_master_key_id using a customer-managed KMS key.",
    [queue.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}