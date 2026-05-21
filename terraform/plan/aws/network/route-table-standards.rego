package aws.network.route_table_standards

# Purpose:
# Enforce basic route table governance.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Default routes to the internet must be intentional.
# - Public route tables should be controlled by approved network modules.
#
# Current baseline:
# Flags internet gateway default routes for governance review.

deny[msg] {
  route := input.resource_changes[_]
  route.type == "aws_route"
  route.mode == "managed"
  not is_delete(route)

  destination := object.get(route.change.after, "destination_cidr_block", "")
  gateway_id := object.get(route.change.after, "gateway_id", "")

  destination == "0.0.0.0/0"
  startswith(gateway_id, "igw-")

  msg := sprintf(
    "aws_route.%s creates public internet route 0.0.0.0/0 to an Internet Gateway. This must be created only by approved network modules.",
    [route.name],
  )
}

deny[msg] {
  route := input.resource_changes[_]
  route.type == "aws_route"
  route.mode == "managed"
  not is_delete(route)

  destination := object.get(route.change.after, "destination_ipv6_cidr_block", "")
  gateway_id := object.get(route.change.after, "gateway_id", "")

  destination == "::/0"
  startswith(gateway_id, "igw-")

  msg := sprintf(
    "aws_route.%s creates public IPv6 route ::/0 to an Internet Gateway. This must be created only by approved network modules.",
    [route.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}