package aws.common.required_tags

# Purpose:
# Enforce mandatory enterprise tags on supported managed resources.
#
# Scope:
# Terraform plan JSON only.
#
# Required tags support:
# - ownership
# - auditability
# - cost allocation
# - environment separation
# - data classification
# - cleanup automation

required_tags := {
  "Name",
  "Environment",
  "Owner",
  "ManagedBy",
  "Application",
  "CostCenter",
  "DataClassification",
}

taggable_resource_types := {
  "aws_s3_bucket",
  "aws_instance",
  "aws_ebs_volume",
  "aws_kms_key",
  "aws_vpc_ipam_pool",
  "aws_vpc",
  "aws_subnet",
  "aws_internet_gateway",
  "aws_eip",
  "aws_nat_gateway",
  "aws_route_table",
  "aws_security_group",
  "aws_iam_role",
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
  taggable_resource_types[resource.type]

  tags := object.get(resource.change.after, "tags", {})

  required := required_tags[_]
  not tags[required]

  msg := sprintf(
    "%s.%s is missing required enterprise tag: %s",
    [resource.type, resource.name, required],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
