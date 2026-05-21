package aws.elasticache.encryption_at_rest

# Purpose:
# Enforce encryption at rest for Amazon ElastiCache Redis/Valkey.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ElastiCache replication groups must enable encryption at rest.
# - Customer-managed KMS keys are preferred for enterprise workloads.
# - Replication groups without at_rest_encryption_enabled are denied.
#
# Note:
# This policy validates encryption at rest for Redis/Valkey replication groups.
# KMS key policy and key rotation are enforced separately under aws.kms policies.

deny[msg] {
  rg := input.resource_changes[_]
  rg.type == "aws_elasticache_replication_group"
  rg.mode == "managed"
  not is_delete(rg)

  at_rest_encryption_enabled := object.get(rg.change.after, "at_rest_encryption_enabled", false)

  at_rest_encryption_enabled != true

  msg := sprintf(
    "aws_elasticache_replication_group.%s must set at_rest_encryption_enabled = true.",
    [rg.name],
  )
}

deny[msg] {
  rg := input.resource_changes[_]
  rg.type == "aws_elasticache_replication_group"
  rg.mode == "managed"
  not is_delete(rg)

  at_rest_encryption_enabled := object.get(rg.change.after, "at_rest_encryption_enabled", false)
  kms_key_id := object.get(rg.change.after, "kms_key_id", "")

  at_rest_encryption_enabled == true
  kms_key_id == ""

  msg := sprintf(
    "aws_elasticache_replication_group.%s must define kms_key_id using a customer-managed KMS key.",
    [rg.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}