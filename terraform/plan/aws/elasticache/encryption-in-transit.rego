package aws.elasticache.encryption_in_transit

# Purpose:
# Enforce encryption in transit for Amazon ElastiCache Redis/Valkey.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ElastiCache replication groups must enable transit encryption.
# - Plaintext Redis traffic is not allowed.
# - Transit encryption is required for auth_token enforcement.
#
# Note:
# This policy validates TLS encryption for Redis/Valkey traffic.
# Security group ingress and subnet placement are enforced separately
# under aws.network and aws.ec2 policies.

deny[msg] {
  rg := input.resource_changes[_]
  rg.type == "aws_elasticache_replication_group"
  rg.mode == "managed"
  not is_delete(rg)

  transit_encryption_enabled := object.get(rg.change.after, "transit_encryption_enabled", false)

  transit_encryption_enabled != true

  msg := sprintf(
    "aws_elasticache_replication_group.%s must set transit_encryption_enabled = true.",
    [rg.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}