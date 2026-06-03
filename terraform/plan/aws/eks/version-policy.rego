package aws.eks.version_policy

# Purpose:
# Enforce approved EKS Kubernetes version standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EKS clusters must explicitly define Kubernetes version.
# - Only approved Kubernetes minor versions are allowed.
# - Unpinned/default cluster versions are not allowed.
#
# Note:
# Keep approved_versions updated through platform governance.
# This prevents accidental cluster creation on unsupported or unapproved versions.

approved_versions := {
  "1.33",
  "1.34",
  "1.35",
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  version := object.get(cluster.change.after, "version", "")

  version == ""

  msg := sprintf(
    "aws_eks_cluster.%s must explicitly define version.",
    [cluster.name],
  )
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  version := object.get(cluster.change.after, "version", "")

  version != ""
  not approved_versions[version]

  msg := sprintf(
    "aws_eks_cluster.%s uses unapproved Kubernetes version '%s'. Approved versions: %v.",
    [cluster.name, version, approved_versions],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
