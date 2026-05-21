package aws.ec2.encrypted_ebs

# Purpose:
# Enforce EBS encryption for EC2 instances, launch templates, and standalone EBS volumes.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# All block storage must be encrypted.
#
# Applies to:
# - aws_instance root_block_device
# - aws_instance ebs_block_device
# - aws_launch_template block_device_mappings.ebs
# - aws_ebs_volume

deny[msg] {
  instance := input.resource_changes[_]
  instance.type == "aws_instance"
  instance.mode == "managed"
  not is_delete(instance)

  device := object.get(instance.change.after, "root_block_device", [])[_]
  encrypted := object.get(device, "encrypted", false)

  not encrypted

  msg := sprintf(
    "aws_instance.%s root_block_device must set encrypted=true.",
    [instance.name],
  )
}

deny[msg] {
  instance := input.resource_changes[_]
  instance.type == "aws_instance"
  instance.mode == "managed"
  not is_delete(instance)

  device := object.get(instance.change.after, "ebs_block_device", [])[_]
  encrypted := object.get(device, "encrypted", false)

  not encrypted

  msg := sprintf(
    "aws_instance.%s ebs_block_device must set encrypted=true.",
    [instance.name],
  )
}

deny[msg] {
  volume := input.resource_changes[_]
  volume.type == "aws_ebs_volume"
  volume.mode == "managed"
  not is_delete(volume)

  encrypted := object.get(volume.change.after, "encrypted", false)

  not encrypted

  msg := sprintf(
    "aws_ebs_volume.%s must set encrypted=true.",
    [volume.name],
  )
}

deny[msg] {
  template := input.resource_changes[_]
  template.type == "aws_launch_template"
  template.mode == "managed"
  not is_delete(template)

  mapping := object.get(template.change.after, "block_device_mappings", [])[_]
  ebs := object.get(mapping, "ebs", [])[_]
  encrypted := object.get(ebs, "encrypted", false)

  not encrypted

  msg := sprintf(
    "aws_launch_template.%s block_device_mappings.ebs must set encrypted=true.",
    [template.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}