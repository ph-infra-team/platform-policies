package aws.ec2.no_ssh_ingress

# Purpose:
# Prevent inbound SSH exposure.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# EC2 management must happen through AWS Systems Manager, not direct SSH.
#
# Disallowed:
# - TCP 22 from any source
# - TCP 22 from 0.0.0.0/0
# - TCP 22 from ::/0
#
# This supports:
# - SSM-only instance management
# - reduced attack surface
# - no public SSH dependency

deny[msg] {
  sg_rule := input.resource_changes[_]
  sg_rule.type == "aws_security_group_rule"
  sg_rule.mode == "managed"
  not is_delete(sg_rule)

  after := sg_rule.change.after
  object.get(after, "type", "") == "ingress"

  allows_port_22(after)

  msg := sprintf(
    "aws_security_group_rule.%s must not allow inbound SSH port 22. Use AWS SSM Session Manager.",
    [sg_rule.name],
  )
}

deny[msg] {
  sg := input.resource_changes[_]
  sg.type == "aws_security_group"
  sg.mode == "managed"
  not is_delete(sg)

  ingress := object.get(sg.change.after, "ingress", [])[_]
  allows_port_22(ingress)

  msg := sprintf(
    "aws_security_group.%s must not allow inbound SSH port 22. Use AWS SSM Session Manager.",
    [sg.name],
  )
}

allows_port_22(rule) {
  from_port := object.get(rule, "from_port", -1)
  to_port := object.get(rule, "to_port", -1)
  protocol := object.get(rule, "protocol", "")

  protocol == "tcp"
  from_port <= 22
  to_port >= 22
}

allows_port_22(rule) {
  from_port := object.get(rule, "from_port", -1)
  to_port := object.get(rule, "to_port", -1)
  protocol := object.get(rule, "protocol", "")

  protocol == "-1"
  from_port <= 22
  to_port >= 22
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}