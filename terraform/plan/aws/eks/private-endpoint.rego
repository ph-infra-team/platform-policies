package aws.eks.private_endpoint

# Purpose:
# Enforce private endpoint access for EKS clusters.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EKS private endpoint access must be enabled.
# - Public Kubernetes API access is allowed only for explicit /32 bootstrap CIDRs.
# - Broad public endpoint exposure is not allowed.
#
# Note:
# This supports private cluster architecture, controlled access through VPN,
# Direct Connect, private networking, or approved admin access paths.
# The restricted public endpoint exception supports local lab runners and AWX
# until those automation systems have a private network path to the cluster API.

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

  endpoint_private_access := object.get(vpc_config[0], "endpoint_private_access", false)

  endpoint_private_access != true

  msg := sprintf(
    "aws_eks_cluster.%s must set vpc_config.endpoint_private_access = true.",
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
  public_access_cidrs := object.get(vpc_config[0], "public_access_cidrs", [])

  endpoint_public_access == true
  count(public_access_cidrs) == 0

  msg := sprintf(
    "aws_eks_cluster.%s has public endpoint access enabled and must define vpc_config.public_access_cidrs.",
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
  public_access_cidrs := object.get(vpc_config[0], "public_access_cidrs", [])
  cidr := public_access_cidrs[_]

  endpoint_public_access == true
  cidr == "0.0.0.0/0"

  msg := sprintf(
    "aws_eks_cluster.%s must not expose the public endpoint to 0.0.0.0/0.",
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
  public_access_cidrs := object.get(vpc_config[0], "public_access_cidrs", [])
  cidr := public_access_cidrs[_]

  endpoint_public_access == true
  cidr == "::/0"

  msg := sprintf(
    "aws_eks_cluster.%s must not expose the public endpoint to ::/0.",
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
  public_access_cidrs := object.get(vpc_config[0], "public_access_cidrs", [])
  cidr := public_access_cidrs[_]

  endpoint_public_access == true
  not regex.match(".*/32$", cidr)

  msg := sprintf(
    "aws_eks_cluster.%s public endpoint CIDR '%s' must be a /32 bootstrap address.",
    [cluster.name, cidr],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
