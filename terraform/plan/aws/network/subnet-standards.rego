package aws.network.subnet_standards

# Purpose:
# Enforce subnet baseline standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Subnets must not auto-assign public IPv4 addresses.
# - Subnets must be associated with an availability zone or AZ ID.
# - Subnets must have required enterprise tags through aws/common policies.

deny[msg] {
  subnet := input.resource_changes[_]
  subnet.type == "aws_subnet"
  subnet.mode == "managed"
  not is_delete(subnet)

  map_public_ip := object.get(subnet.change.after, "map_public_ip_on_launch", false)

  map_public_ip

  msg := sprintf(
    "aws_subnet.%s must not set map_public_ip_on_launch=true.",
    [subnet.name],
  )
}

deny[msg] {
  subnet := input.resource_changes[_]
  subnet.type == "aws_subnet"
  subnet.mode == "managed"
  not is_delete(subnet)

  az := object.get(subnet.change.after, "availability_zone", "")
  az_id := object.get(subnet.change.after, "availability_zone_id", "")

  az == ""
  az_id == ""

  msg := sprintf(
    "aws_subnet.%s must define availability_zone or availability_zone_id.",
    [subnet.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}