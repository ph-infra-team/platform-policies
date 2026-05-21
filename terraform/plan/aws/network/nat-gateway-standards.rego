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

  allocation_id := object.get(nat.change.after, "allocation_id", "")

  allocation_id == ""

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

  subnet_id := object.get(nat.change.after, "subnet_id", "")

  subnet_id == ""

  msg := sprintf(
    "aws_nat_gateway.%s must define subnet_id.",
    [nat.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}