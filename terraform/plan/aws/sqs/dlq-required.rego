package aws.sqs.dlq_required

# Purpose:
# Enforce dead-letter queue standards for Amazon SQS.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - SQS queues must define redrive_policy.
# - Dead-letter queues are required for failed message isolation.
# - maxReceiveCount must be greater than zero.
#
# Note:
# This policy validates that queues have DLQ routing configured.
# Later versions can validate exact dead-letter target queue relationships,
# queue naming standards, and retention policies.

deny[msg] {
  queue := input.resource_changes[_]
  queue.type == "aws_sqs_queue"
  queue.mode == "managed"
  not is_delete(queue)

  redrive_policy := object.get(queue.change.after, "redrive_policy", "")

  redrive_policy == ""

  msg := sprintf(
    "aws_sqs_queue.%s must define redrive_policy for dead-letter queue handling.",
    [queue.name],
  )
}

deny[msg] {
  queue := input.resource_changes[_]
  queue.type == "aws_sqs_queue"
  queue.mode == "managed"
  not is_delete(queue)

  redrive_policy := object.get(queue.change.after, "redrive_policy", "")
  redrive_policy != ""

  policy := json.unmarshal(redrive_policy)
  max_receive_count := object.get(policy, "maxReceiveCount", 0)

  max_receive_count <= 0

  msg := sprintf(
    "aws_sqs_queue.%s redrive_policy.maxReceiveCount must be greater than 0.",
    [queue.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}