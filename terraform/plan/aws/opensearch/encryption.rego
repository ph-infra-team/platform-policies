package aws.opensearch.encryption

# Purpose:
# Enforce encryption at rest for Amazon OpenSearch domains.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - OpenSearch domains must enable encryption at rest.
# - OpenSearch domains must use a customer-managed KMS key.
#
# Note:
# This policy validates domain-level encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  encrypt_at_rest := object.get(domain.change.after, "encrypt_at_rest", [])

  count(encrypt_at_rest) == 0

  msg := sprintf(
    "aws_opensearch_domain.%s must define encrypt_at_rest.",
    [domain.name],
  )
}

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  encrypt_at_rest := object.get(domain.change.after, "encrypt_at_rest", [])
  count(encrypt_at_rest) > 0

  enabled := object.get(encrypt_at_rest[0], "enabled", false)

  enabled != true

  msg := sprintf(
    "aws_opensearch_domain.%s must set encrypt_at_rest.enabled = true.",
    [domain.name],
  )
}

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  encrypt_at_rest := object.get(domain.change.after, "encrypt_at_rest", [])
  count(encrypt_at_rest) > 0

  enabled := object.get(encrypt_at_rest[0], "enabled", false)
  kms_key_id := object.get(encrypt_at_rest[0], "kms_key_id", "")

  enabled == true
  kms_key_id == ""

  msg := sprintf(
    "aws_opensearch_domain.%s must define encrypt_at_rest.kms_key_id using a customer-managed KMS key.",
    [domain.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}