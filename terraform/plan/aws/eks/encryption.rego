package aws.eks.encryption

# Purpose:
# Enforce EKS secrets encryption using KMS.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EKS clusters must configure encryption_config.
# - EKS encryption_config must include secrets as protected resources.
# - EKS encryption_config must define provider.key_arn.
#
# Note:
# This policy enforces Kubernetes secrets encryption at rest using AWS KMS.
# KMS key policy and rotation are enforced separately under aws.kms policies.

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  encryption_config := object.get(cluster.change.after, "encryption_config", [])

  count(encryption_config) == 0

  msg := sprintf(
    "aws_eks_cluster.%s must define encryption_config for Kubernetes secrets encryption.",
    [cluster.name],
  )
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  encryption_config := object.get(cluster.change.after, "encryption_config", [])
  count(encryption_config) > 0

  resources := object.get(encryption_config[0], "resources", [])

  not includes_secrets_resource(resources)

  msg := sprintf(
    "aws_eks_cluster.%s encryption_config.resources must include secrets.",
    [cluster.name],
  )
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  encryption_config := object.get(cluster.change.after, "encryption_config", [])
  count(encryption_config) > 0

  provider := object.get(encryption_config[0], "provider", [])
  count(provider) == 0

  msg := sprintf(
    "aws_eks_cluster.%s encryption_config must define provider.key_arn.",
    [cluster.name],
  )
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  encryption_config := object.get(cluster.change.after, "encryption_config", [])
  count(encryption_config) > 0

  provider := object.get(encryption_config[0], "provider", [])
  count(provider) > 0

  not provider_key_arn_defined_or_unknown(cluster)

  msg := sprintf(
    "aws_eks_cluster.%s encryption_config.provider.key_arn must use a customer-managed KMS key.",
    [cluster.name],
  )
}

includes_secrets_resource(resources) {
  resources[_] == "secrets"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

provider_key_arn_defined_or_unknown(cluster) {
  encryption_config := object.get(cluster.change.after, "encryption_config", [])[_]
  provider := object.get(encryption_config, "provider", [])[_]
  key_arn := object.get(provider, "key_arn", "")
  key_arn != ""
}

provider_key_arn_defined_or_unknown(cluster) {
  encryption_config_unknown := object.get(cluster.change.after_unknown, "encryption_config", [])[_]
  provider_unknown := object.get(encryption_config_unknown, "provider", [])[_]
  object.get(provider_unknown, "key_arn", false) == true
}
