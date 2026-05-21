package aws.elasticache.auth_token_required

# Purpose:
# Enforce authentication standards for Amazon ElastiCache Redis/Valkey replication groups.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Redis/Valkey replication groups must define auth_token.
# - Transit encryption must be enabled when auth_token is used.
# - Unauthenticated cache access is not allowed for enterprise workloads.
#
# Note:
# Terraform plan JSON may mark auth_token as sensitive.
# This policy validates presence, not the secret value itself.
# Secret storage and rotation should be handled through approved secret management workflows.

deny[msg] {
  rg := input.resource_changes[_]
  rg.type == "aws_elasticache_replication_group"
  rg.mode == "managed"
  not is_delete(rg)

  auth_token := object.get(rg.change.after, "auth_token", "")

  auth_token == ""

  msg := sprintf(
    "aws_elasticache_replication_group.%s must define auth_token for Redis/Valkey authentication.",
    [rg.name],
  )
}

deny[msg] {
  rg := input.resource_changes[_]
  rg.type == "aws_elasticache_replication_group"
  rg.mode == "managed"
  not is_delete(rg)

  auth_token := object.get(rg.change.after, "auth_token", "")
  transit_encryption_enabled := object.get(rg.change.after, "transit_encryption_enabled", false)

  auth_token != ""
  transit_encryption_enabled != true

  msg := sprintf(
    "aws_elasticache_replication_group.%s must enable transit_encryption_enabled when auth_token is configured.",
    [rg.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}