package aws.route53.private_zone_standards

# Purpose:
# Enforce Route 53 private hosted zone standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Private hosted zones must be associated with at least one VPC.
# - Private hosted zones must not be created without VPC association.
# - Internal DNS zones must remain private and VPC-scoped.
#
# Note:
# This policy focuses on private hosted zone governance.
# Public hosted zone ownership, domain registration, and DNS delegation
# controls can be enforced separately under enterprise domain governance.

deny[msg] {
  zone := input.resource_changes[_]
  zone.type == "aws_route53_zone"
  zone.mode == "managed"
  not is_delete(zone)

  vpc := object.get(zone.change.after, "vpc", [])

  count(vpc) == 0

  msg := sprintf(
    "aws_route53_zone.%s must define vpc association for private hosted zone usage.",
    [zone.name],
  )
}

deny[msg] {
  zone := input.resource_changes[_]
  zone.type == "aws_route53_zone"
  zone.mode == "managed"
  not is_delete(zone)

  vpc := object.get(zone.change.after, "vpc", [])
  count(vpc) > 0

  vpc_id := object.get(vpc[0], "vpc_id", "")

  vpc_id == ""

  msg := sprintf(
    "aws_route53_zone.%s private hosted zone must define vpc.vpc_id.",
    [zone.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}