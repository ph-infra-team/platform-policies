package aws.ec2.approved_ami

# Purpose:
# Enforce approved AMI usage for EC2 instances and launch templates.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# EC2 workloads must use AMIs that come from approved internal image pipelines
# or approved enterprise AMI naming patterns.
#
# Current baseline:
# - Blocks missing AMI values on aws_instance.
# - Allows AMIs that are provided dynamically from variables/data sources.
# - Stronger AMI ownership validation can be added later using metadata or
#   centralized approved AMI catalogs.

deny[msg] {
  instance := input.resource_changes[_]
  instance.type == "aws_instance"
  instance.mode == "managed"
  not is_delete(instance)

  ami := object.get(instance.change.after, "ami", "")

  ami == ""

  msg := sprintf(
    "aws_instance.%s must define an AMI using an approved variable, data source, or image pipeline output.",
    [instance.name],
  )
}

deny[msg] {
  template := input.resource_changes[_]
  template.type == "aws_launch_template"
  template.mode == "managed"
  not is_delete(template)

  image_id := object.get(template.change.after, "image_id", "")

  image_id == ""

  msg := sprintf(
    "aws_launch_template.%s must define image_id using an approved variable, data source, or image pipeline output.",
    [template.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}