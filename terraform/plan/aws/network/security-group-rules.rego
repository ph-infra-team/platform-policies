package aws.network.security_group_rules

# Purpose:
# Enforce baseline security group rule standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Ingress must not be open to the internet.
# - Egress may be open only for explicit workload egress patterns.
# - SSH ingress is separately blocked by ec2/no-ssh-ingress.rego.

deny[msg] {
  rule := input.resource_changes[_]
  rule.type == "aws_vpc_security_group_ingress_rule"
  rule.mode == "managed"
  not is_delete(rule)

  cidr := object.get(rule.change.after, "cidr_ipv4", "")
  cidr == "0.0.0.0/0"

  msg := sprintf(
    "aws_vpc_security_group_ingress_rule.%s must not allow ingress from 0.0.0.0/0.",
    [rule.name],
  )
}

deny[msg] {
  rule := input.resource_changes[_]
  rule.type == "aws_security_group_rule"
  rule.mode == "managed"
  not is_delete(rule)

  rule_type := object.get(rule.change.after, "type", "")
  cidr_blocks := object.get(rule.change.after, "cidr_blocks", [])

  rule_type == "ingress"
  cidr_blocks[_] == "0.0.0.0/0"

  msg := sprintf(
    "aws_security_group_rule.%s must not allow ingress from 0.0.0.0/0.",
    [rule.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
