package aws.ec2.no_public_ip

# Purpose:
# Prevent public IP assignment on EC2 instances and launch templates.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# EC2 instances must not receive public IP addresses.
# Instance access and configuration should happen through:
# - AWS Systems Manager Session Manager
# - AWS Systems Manager Run Command
# - private connectivity
#
# This supports:
# - no inbound SSH exposure
# - no public instance access
# - reduced attack surface
# - better auditability through AWS APIs

deny[msg] {
  instance := input.resource_changes[_]
  instance.type == "aws_instance"
  instance.mode == "managed"
  not is_delete(instance)

  associate_public_ip := object.get(instance.change.after, "associate_public_ip_address", false)

  associate_public_ip

  msg := sprintf(
    "aws_instance.%s must not set associate_public_ip_address=true. Use SSM-based management instead.",
    [instance.name],
  )
}

deny[msg] {
  template := input.resource_changes[_]
  template.type == "aws_launch_template"
  template.mode == "managed"
  not is_delete(template)

  network_interface := object.get(template.change.after, "network_interfaces", [])[_]
  associate_public_ip := object.get(network_interface, "associate_public_ip_address", false)

  associate_public_ip

  msg := sprintf(
    "aws_launch_template.%s network_interfaces must not set associate_public_ip_address=true. Use SSM-based management instead.",
    [template.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}