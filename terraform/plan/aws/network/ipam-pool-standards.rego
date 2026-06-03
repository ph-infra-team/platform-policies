package aws.network.ipam_pool_standards

# Purpose:
# Enforce enterprise standards for AWS VPC IPAM pools.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - IPAM pools must define a regional locale for VPC allocations.
# - IPAM pools must not enable auto_import by default.
# - IPv4 pools must define allocation min/default/max netmask controls.

deny[msg] {
  pool := input.resource_changes[_]
  pool.type == "aws_vpc_ipam_pool"
  pool.mode == "managed"
  not is_delete(pool)

  locale := object.get(pool.change.after, "locale", "")

  locale == ""

  msg := sprintf(
    "aws_vpc_ipam_pool.%s must define locale for regional allocations.",
    [pool.name],
  )
}

deny[msg] {
  pool := input.resource_changes[_]
  pool.type == "aws_vpc_ipam_pool"
  pool.mode == "managed"
  not is_delete(pool)

  auto_import := object.get(pool.change.after, "auto_import", false)

  auto_import == true

  msg := sprintf(
    "aws_vpc_ipam_pool.%s must not enable auto_import without explicit platform approval.",
    [pool.name],
  )
}

deny[msg] {
  pool := input.resource_changes[_]
  pool.type == "aws_vpc_ipam_pool"
  pool.mode == "managed"
  not is_delete(pool)

  address_family := object.get(pool.change.after, "address_family", "")
  default_netmask := object.get(pool.change.after, "allocation_default_netmask_length", null)

  address_family == "ipv4"
  default_netmask == null

  msg := sprintf(
    "aws_vpc_ipam_pool.%s must define allocation_default_netmask_length.",
    [pool.name],
  )
}

deny[msg] {
  pool := input.resource_changes[_]
  pool.type == "aws_vpc_ipam_pool"
  pool.mode == "managed"
  not is_delete(pool)

  address_family := object.get(pool.change.after, "address_family", "")
  min_netmask := object.get(pool.change.after, "allocation_min_netmask_length", null)

  address_family == "ipv4"
  min_netmask == null

  msg := sprintf(
    "aws_vpc_ipam_pool.%s must define allocation_min_netmask_length.",
    [pool.name],
  )
}

deny[msg] {
  pool := input.resource_changes[_]
  pool.type == "aws_vpc_ipam_pool"
  pool.mode == "managed"
  not is_delete(pool)

  address_family := object.get(pool.change.after, "address_family", "")
  max_netmask := object.get(pool.change.after, "allocation_max_netmask_length", null)

  address_family == "ipv4"
  max_netmask == null

  msg := sprintf(
    "aws_vpc_ipam_pool.%s must define allocation_max_netmask_length.",
    [pool.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
