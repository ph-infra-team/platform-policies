package aws.eks.control_plane_logging

# Purpose:
# Enforce EKS control plane audit logging standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EKS clusters must enable control plane logging.
# - Required log types are api, audit, authenticator, controllerManager, and scheduler.
#
# Note:
# Control plane logs are required for auditability, incident investigation,
# authentication tracing, and operational troubleshooting.

required_log_types := {
  "api",
  "audit",
  "authenticator",
  "controllerManager",
  "scheduler",
}

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_eks_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  enabled_log_types := object.get(cluster.change.after, "enabled_cluster_log_types", [])

  missing := required_log_types - {log_type | log_type := enabled_log_types[_]}

  count(missing) > 0

  msg := sprintf(
    "aws_eks_cluster.%s must enable all required control plane logs. Missing: %v.",
    [cluster.name, missing],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}