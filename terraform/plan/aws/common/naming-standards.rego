package aws.common.naming_standards

# Purpose:
# Enforce consistent enterprise naming standards through the Name tag.
#
# Scope:
# Terraform plan JSON only.
#
# Standard:
# - lowercase letters
# - numbers
# - hyphens
# - starts with letter/number
# - 3 to 63 characters
#
# Example:
# - dev-platform-s3
# - prod-payments-api
# - shared-network-vpc

valid_name_regex := "^[a-z0-9][a-z0-9-]{2,62}$"

name_required_types := {
  "aws_s3_bucket",
  "aws_kms_key",
  "aws_vpc_ipam_pool",
  "aws_instance",
  "aws_ebs_volume",
  "aws_vpc",
  "aws_subnet",
  "aws_internet_gateway",
  "aws_eip",
  "aws_nat_gateway",
  "aws_route_table",
  "aws_security_group",
  "aws_db_instance",
  "aws_eks_cluster",
  "aws_ecs_cluster",
  "aws_efs_file_system",
  "aws_lb",
  "aws_lb_target_group",
  "aws_cloudwatch_log_group",
  "aws_secretsmanager_secret",
  "aws_sqs_queue",
  "aws_sns_topic",
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  name_required_types[resource.type]

  tags := object.get(resource.change.after, "tags", {})
  name := object.get(tags, "Name", "")

  name == ""

  msg := sprintf(
    "%s.%s is missing required Name tag.",
    [resource.type, resource.name],
  )
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  name_required_types[resource.type]

  tags := object.get(resource.change.after, "tags", {})
  name := object.get(tags, "Name", "")

  name != ""
  not regex.match(valid_name_regex, name)

  msg := sprintf(
    "%s.%s has invalid Name tag '%s'. Use lowercase letters, numbers, and hyphens only.",
    [resource.type, resource.name, name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
