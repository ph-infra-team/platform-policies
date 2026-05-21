package aws.opensearch.node_to_node_encryption

# Purpose:
# Enforce node-to-node encryption for Amazon OpenSearch domains.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - OpenSearch domains must enable node-to-node encryption.
# - Plaintext communication between OpenSearch nodes is not allowed.
#
# Note:
# This policy validates inter-node encryption.
# Domain access policies, VPC placement, and public exposure are enforced separately.

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  node_to_node_encryption := object.get(domain.change.after, "node_to_node_encryption", [])

  count(node_to_node_encryption) == 0

  msg := sprintf(
    "aws_opensearch_domain.%s must define node_to_node_encryption.",
    [domain.name],
  )
}

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  node_to_node_encryption := object.get(domain.change.after, "node_to_node_encryption", [])
  count(node_to_node_encryption) > 0

  enabled := object.get(node_to_node_encryption[0], "enabled", false)

  enabled != true

  msg := sprintf(
    "aws_opensearch_domain.%s must set node_to_node_encryption.enabled = true.",
    [domain.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}