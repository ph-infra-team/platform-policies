package aws.network.ipam_required

# Purpose:
# Require AWS VPC IPAM usage for VPC CIDR allocation.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# VPC CIDRs must be allocated from AWS VPC IPAM instead of manually assigned.
#
# Required:
# - aws_vpc must use ipv4_ipam_pool_id
# - aws_vpc must use ipv4_netmask_length
#
# This improves:
# - IP address governance
# - overlap prevention
# - centralized network planning
# - multi-account network consistency

deny[msg] {
  vpc := input.resource_changes[_]
  vpc.type == "aws_vpc"
  vpc.mode == "managed"
  not is_delete(vpc)

  not has_planned_attribute(vpc, "ipv4_ipam_pool_id")

  msg := sprintf(
    "aws_vpc.%s must allocate CIDR from AWS VPC IPAM using ipv4_ipam_pool_id.",
    [vpc.name],
  )
}

deny[msg] {
  vpc := input.resource_changes[_]
  vpc.type == "aws_vpc"
  vpc.mode == "managed"
  not is_delete(vpc)

  not has_planned_attribute(vpc, "ipv4_netmask_length")

  msg := sprintf(
    "aws_vpc.%s must define ipv4_netmask_length for IPAM-based CIDR allocation.",
    [vpc.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

has_planned_attribute(resource, attribute) {
  after := object.get(resource.change, "after", {})
  value := object.get(after, attribute, "")
  value != ""
  value != 0
}

has_planned_attribute(resource, attribute) {
  after_unknown := object.get(resource.change, "after_unknown", {})
  unknown := object.get(after_unknown, attribute, false)
  unknown == true
}
