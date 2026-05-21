package aws.opensearch.no_public_domain

# Purpose:
# Prevent public Amazon OpenSearch domains.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - OpenSearch domains must be deployed inside a VPC.
# - Public endpoint-only OpenSearch domains are not allowed.
# - Domain exposure must be controlled through private networking and approved ingress patterns.
#
# Note:
# This policy validates VPC placement using vpc_options.
# Security group and subnet standards are enforced separately under aws.network and aws.ec2 policies.

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  vpc_options := object.get(domain.change.after, "vpc_options", [])

  count(vpc_options) == 0

  msg := sprintf(
    "aws_opensearch_domain.%s must define vpc_options and must not be publicly exposed.",
    [domain.name],
  )
}

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  vpc_options := object.get(domain.change.after, "vpc_options", [])
  count(vpc_options) > 0

  subnet_ids := object.get(vpc_options[0], "subnet_ids", [])

  count(subnet_ids) == 0

  msg := sprintf(
    "aws_opensearch_domain.%s must define vpc_options.subnet_ids for private VPC placement.",
    [domain.name],
  )
}

deny[msg] {
  domain := input.resource_changes[_]
  domain.type == "aws_opensearch_domain"
  domain.mode == "managed"
  not is_delete(domain)

  vpc_options := object.get(domain.change.after, "vpc_options", [])
  count(vpc_options) > 0

  security_group_ids := object.get(vpc_options[0], "security_group_ids", [])

  count(security_group_ids) == 0

  msg := sprintf(
    "aws_opensearch_domain.%s must define vpc_options.security_group_ids for controlled private access.",
    [domain.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}