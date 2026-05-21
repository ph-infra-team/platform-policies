package aws.ec2.ssm_required

# Purpose:
# Enforce AWS Systems Manager management for EC2.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# EC2 instances must be manageable through AWS Systems Manager instead of public SSH.
#
# This policy requires EC2 instances and launch templates to attach an IAM instance profile.
#
# Note:
# This baseline cannot fully prove the profile has AmazonSSMManagedInstanceCore
# unless IAM role policy attachments are also inspected. That deeper IAM validation
# should be added under terraform/plan/aws/iam/.
#
# Current enforcement:
# - aws_instance must define iam_instance_profile
# - aws_launch_template must define iam_instance_profile
#
# Supported access pattern:
# - no public IP
# - no inbound SSH
# - AWX uses aws_ssm connection plugin
# - configuration runs through AWS SSM APIs

deny[msg] {
  instance := input.resource_changes[_]
  instance.type == "aws_instance"
  instance.mode == "managed"
  not is_delete(instance)

  profile := object.get(instance.change.after, "iam_instance_profile", "")

  profile == ""

  msg := sprintf(
    "aws_instance.%s must attach an IAM instance profile for SSM management.",
    [instance.name],
  )
}

deny[msg] {
  template := input.resource_changes[_]
  template.type == "aws_launch_template"
  template.mode == "managed"
  not is_delete(template)

  profiles := object.get(template.change.after, "iam_instance_profile", [])
  not launch_template_has_instance_profile(profiles)

  msg := sprintf(
    "aws_launch_template.%s must attach iam_instance_profile for SSM management.",
    [template.name],
  )
}

launch_template_has_instance_profile(profiles) {
  profile := profiles[_]
  name := object.get(profile, "name", "")
  name != ""
}

launch_template_has_instance_profile(profiles) {
  profile := profiles[_]
  arn := object.get(profile, "arn", "")
  arn != ""
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}