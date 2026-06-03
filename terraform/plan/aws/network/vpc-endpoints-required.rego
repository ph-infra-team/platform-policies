package aws.network.vpc_endpoints_required

# Purpose:
# Require evidence of private AWS Systems Manager connectivity for EC2 workloads.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# EC2 instances should be managed privately through AWS Systems Manager.
#
# Valid evidence:
# - SSM VPC endpoints are created in the current plan
# - Existing SSM VPC endpoints are referenced using data sources
#
# Required endpoint services:
# - ssm
# - ssmmessages
# - ec2messages
#
# Important:
# In enterprise environments, VPC endpoints are often created by a separate
# network foundation repo. Application or compute repos may only reference them.
#
# Therefore this policy must not require endpoint creation in the same plan.
#
# EKS managed node groups use aws_launch_template for node bootstrap settings,
# but they are governed by EKS node group policies and cluster/network baseline
# policies. They do not use EC2 SSM instance-profile management semantics.

required_ssm_services := {
  "ssm",
  "ssmmessages",
  "ec2messages",
}

deny[msg] {
  ec2_planned
  required := required_ssm_services[_]
  not ssm_endpoint_evidence_exists(required)

  msg := sprintf(
    "EC2 workloads require evidence of private SSM connectivity for service '%s'. Create the endpoint in the network stack or reference an existing endpoint using data sources.",
    [required],
  )
}

ec2_planned {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  ec2_resource_type(resource.type)
  not eks_managed_node_launch_template(resource)
}

ec2_resource_type(resource_type) {
  resource_type == "aws_instance"
}

ec2_resource_type(resource_type) {
  resource_type == "aws_launch_template"
}

eks_managed_node_launch_template(resource) {
  resource.type == "aws_launch_template"
  tags := object.get(resource.change.after, "tags", {})
  object.get(tags, "Module", "") == "tf-aws-eks-node-group"
}

eks_managed_node_launch_template(resource) {
  resource.type == "aws_launch_template"
  tags := object.get(resource.change.after, "tags", {})
  object.get(tags, "ResourceRole", "") == "eks-node-launch-template"
}

ssm_endpoint_evidence_exists(required_service) {
  endpoint := input.resource_changes[_]
  endpoint.type == "aws_vpc_endpoint"
  endpoint.mode == "managed"
  not is_delete(endpoint)

  service_name := object.get(endpoint.change.after, "service_name", "")
  contains(service_name, sprintf(".%s", [required_service]))
}

ssm_endpoint_evidence_exists(required_service) {
  data_source := input.configuration.root_module.resources[_]
  data_source.mode == "data"
  data_source.type == "aws_vpc_endpoint"

  service_name := object.get(data_source.expressions.service_name.constant_value, "", "")
  contains(service_name, sprintf(".%s", [required_service]))
}

ssm_endpoint_evidence_exists(required_service) {
  data_source := input.configuration.root_module.resources[_]
  data_source.mode == "data"
  data_source.type == "aws_vpc_endpoint"

  object.get(data_source, "name", "") == required_service
  object.get(data_source.expressions, "service_name", null) != null
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
