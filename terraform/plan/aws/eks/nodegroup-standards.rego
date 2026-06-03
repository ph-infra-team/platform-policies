package aws.eks.nodegroup_standards

# Purpose:
# Enforce baseline standards for EKS managed node groups.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - EKS node groups must not use remote SSH access.
# - EKS node groups must define scaling_config.
# - desired_size must be at least 2 for baseline availability.
# - min_size must be at least 1.
# - max_size must be greater than or equal to desired_size.
# - Node groups must use private subnets supplied through subnet_ids.
#
# Note:
# This policy enforces managed node group baseline controls.
# AMI, launch template, disk encryption, taints, labels, and workload separation
# can be expanded later based on platform standards.

deny[msg] {
  nodegroup := input.resource_changes[_]
  nodegroup.type == "aws_eks_node_group"
  nodegroup.mode == "managed"
  not is_delete(nodegroup)

  remote_access := object.get(nodegroup.change.after, "remote_access", [])

  count(remote_access) > 0

  msg := sprintf(
    "aws_eks_node_group.%s must not define remote_access. Use SSM/private access patterns instead of SSH.",
    [nodegroup.name],
  )
}

deny[msg] {
  nodegroup := input.resource_changes[_]
  nodegroup.type == "aws_eks_node_group"
  nodegroup.mode == "managed"
  not is_delete(nodegroup)

  scaling_config := object.get(nodegroup.change.after, "scaling_config", [])

  count(scaling_config) == 0

  msg := sprintf(
    "aws_eks_node_group.%s must define scaling_config.",
    [nodegroup.name],
  )
}

deny[msg] {
  nodegroup := input.resource_changes[_]
  nodegroup.type == "aws_eks_node_group"
  nodegroup.mode == "managed"
  not is_delete(nodegroup)

  scaling_config := object.get(nodegroup.change.after, "scaling_config", [])
  count(scaling_config) > 0

  desired_size := object.get(scaling_config[0], "desired_size", 0)

  desired_size < 2

  msg := sprintf(
    "aws_eks_node_group.%s scaling_config.desired_size must be at least 2 for baseline availability.",
    [nodegroup.name],
  )
}

deny[msg] {
  nodegroup := input.resource_changes[_]
  nodegroup.type == "aws_eks_node_group"
  nodegroup.mode == "managed"
  not is_delete(nodegroup)

  scaling_config := object.get(nodegroup.change.after, "scaling_config", [])
  count(scaling_config) > 0

  min_size := object.get(scaling_config[0], "min_size", 0)

  min_size < 1

  msg := sprintf(
    "aws_eks_node_group.%s scaling_config.min_size must be at least 1.",
    [nodegroup.name],
  )
}

deny[msg] {
  nodegroup := input.resource_changes[_]
  nodegroup.type == "aws_eks_node_group"
  nodegroup.mode == "managed"
  not is_delete(nodegroup)

  scaling_config := object.get(nodegroup.change.after, "scaling_config", [])
  count(scaling_config) > 0

  desired_size := object.get(scaling_config[0], "desired_size", 0)
  max_size := object.get(scaling_config[0], "max_size", 0)

  max_size < desired_size

  msg := sprintf(
    "aws_eks_node_group.%s scaling_config.max_size must be greater than or equal to desired_size.",
    [nodegroup.name],
  )
}

deny[msg] {
  nodegroup := input.resource_changes[_]
  nodegroup.type == "aws_eks_node_group"
  nodegroup.mode == "managed"
  not is_delete(nodegroup)

  not has_planned_attribute(nodegroup, "subnet_ids")

  msg := sprintf(
    "aws_eks_node_group.%s must define subnet_ids for private node placement.",
    [nodegroup.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

has_planned_attribute(resource, attribute) {
  after := object.get(resource.change, "after", {})
  value := object.get(after, attribute, [])
  count(value) > 0
}

has_planned_attribute(resource, attribute) {
  after_unknown := object.get(resource.change, "after_unknown", {})
  unknown := object.get(after_unknown, attribute, false)
  unknown == true
}

has_planned_attribute(resource, attribute) {
  after_unknown := object.get(resource.change, "after_unknown", {})
  unknown := object.get(after_unknown, attribute, [])
  is_array(unknown)
  count(unknown) > 0
}
