package aws.network.nat_gateway_standards

# Purpose:
# Enforce NAT Gateway baseline standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - NAT Gateway must use an Elastic IP allocation.
# - NAT Gateway must be explicitly associated to a subnet.
# - NAT Gateway should be created only by approved network modules.
#
# Note:
# This policy validates required NAT Gateway attributes.
# Cost/topology standards such as "one NAT per AZ" require cross-resource
# environment context and can be added later.

deny[msg] {
  nat := input.resource_changes[_]
  nat.type == "aws_nat_gateway"
  nat.mode == "managed"
  not is_delete(nat)

  not has_planned_attribute(nat, "allocation_id")

  msg := sprintf(
    "aws_nat_gateway.%s must define allocation_id using an Elastic IP.",
    [nat.name],
  )
}

deny[msg] {
  nat := input.resource_changes[_]
  nat.type == "aws_nat_gateway"
  nat.mode == "managed"
  not is_delete(nat)

  not has_planned_attribute(nat, "subnet_id")

  msg := sprintf(
    "aws_nat_gateway.%s must define subnet_id.",
    [nat.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

has_planned_attribute(resource, attribute) {
  after := object.get(resource.change, "after", {})
  value := object.get(after, attribute, "")
  value != ""
}

has_planned_attribute(resource, attribute) {
  after_unknown := object.get(resource.change, "after_unknown", {})
  unknown := object.get(after_unknown, attribute, false)
  unknown == true
}
