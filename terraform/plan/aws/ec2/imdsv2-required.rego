package aws.ec2.imdsv2_required

# Purpose:
# Enforce EC2 Instance Metadata Service Version 2.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# EC2 instances and launch templates must require IMDSv2.
#
# Required setting:
# metadata_options.http_tokens = "required"
#
# Why:
# IMDSv2 reduces SSRF-style metadata credential theft risk
# by requiring session-oriented metadata requests.

deny[msg] {
  instance := input.resource_changes[_]
  instance.type == "aws_instance"
  instance.mode == "managed"
  not is_delete(instance)

  metadata := object.get(instance.change.after, "metadata_options", [])
  not metadata_requires_imdsv2(metadata)

  msg := sprintf(
    "aws_instance.%s must require IMDSv2 by setting metadata_options.http_tokens=required.",
    [instance.name],
  )
}

deny[msg] {
  template := input.resource_changes[_]
  template.type == "aws_launch_template"
  template.mode == "managed"
  not is_delete(template)

  metadata := object.get(template.change.after, "metadata_options", [])
  not metadata_requires_imdsv2(metadata)

  msg := sprintf(
    "aws_launch_template.%s must require IMDSv2 by setting metadata_options.http_tokens=required.",
    [template.name],
  )
}

metadata_requires_imdsv2(metadata) {
  option := metadata[_]
  object.get(option, "http_tokens", "") == "required"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}