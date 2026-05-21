package aws.eks.private_endpoint

# Purpose:
# Enforce private endpoint access for EKS clusters.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EKS public endpoint access must be disabled.
# - EKS private endpoint access must be enabled.
# - Public Kubernetes API exposure is not allowed.
#
# Note:
# This supports private cluster architecture, controlled access through VPN,
# Direct Connect, private networking, or approved admin access paths.

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  vpc_config := object.get(cluster.change.after, "vpc_config", [])

  count(vpc_config) == 0

  msg := sprintf(
    "aws_eks_cluster.%s must define vpc_config with private endpoint access.",
    [cluster.name],
  )
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  vpc_config := object.get(cluster.change.after, "vpc_config", [])
  count(vpc_config) > 0

  endpoint_public_access := object.get(vpc_config[0], "endpoint_public_access", true)

  endpoint_public_access == true

  msg := sprintf(
    "aws_eks_cluster.%s must set vpc_config.endpoint_public_access = false.",
    [cluster.name],
  )
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  vpc_config := object.get(cluster.change.after, "vpc_config", [])
  count(vpc_config) > 0

  endpoint_private_access := object.get(vpc_config[0], "endpoint_private_access", false)

  endpoint_private_access != true

  msg := sprintf(
    "aws_eks_cluster.%s must set vpc_config.endpoint_private_access = true.",
    [cluster.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}