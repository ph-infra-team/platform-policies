package aws.cloudwatch.encrypted_log_groups

# Purpose:
# Enforce KMS encryption for CloudWatch Log Groups.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Every CloudWatch Log Group must use a customer-managed KMS key.
# - Log groups without kms_key_id are denied.
#
# Note:
# This policy validates log group encryption at plan time.
# KMS key policy validation is handled separately under aws.kms policies.

deny[msg] {
  log_group := input.resource_changes[_]
  log_group.type == "aws_cloudwatch_log_group"
  log_group.mode == "managed"
  not is_delete(log_group)

  not has_planned_attribute(log_group, "kms_key_id")

  msg := sprintf(
    "aws_cloudwatch_log_group.%s must define kms_key_id for customer-managed KMS encryption.",
    [log_group.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

has_planned_attribute(resource, attribute) {
  after := object.get(resource.change, "after", {})
  value := object.get(after, attribute, "")
  value != ""
}

has_planned_attribute(resource, attribute) {
  after_unknown := object.get(resource.change, "after_unknown", {})
  unknown := object.get(after_unknown, attribute, false)
  unknown == true
}
