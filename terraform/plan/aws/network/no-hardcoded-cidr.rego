package aws.network.no_hardcoded_cidr

# Purpose:
# Prevent unmanaged hardcoded CIDR blocks in VPC and subnet resources.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# Network CIDRs should come from IPAM or approved centralized network allocation.
#
# Current baseline:
# Blocks directly planned CIDR blocks on VPCs and subnets.
#
# Future:
# Allow CIDRs when sourced from aws_vpc_ipam_pool_cidr or approved IPAM metadata.

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  cidr_controlled_resource(resource.type)

  cidr := object.get(resource.change.after, "cidr_block", "")

  cidr != ""

  msg := sprintf(
    "%s.%s defines hardcoded cidr_block '%s'. Use enterprise IPAM allocation instead.",
    [resource.type, resource.name, cidr],
  )
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  cidr_controlled_resource(resource.type)

  ipv6_cidr := object.get(resource.change.after, "ipv6_cidr_block", "")

  ipv6_cidr != ""

  msg := sprintf(
    "%s.%s defines hardcoded ipv6_cidr_block '%s'. Use enterprise IPAM allocation instead.",
    [resource.type, resource.name, ipv6_cidr],
  )
}

cidr_controlled_resource(resource_type) {
  resource_type == "aws_vpc"
}

cidr_controlled_resource(resource_type) {
  resource_type == "aws_subnet"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}