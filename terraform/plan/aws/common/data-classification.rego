package aws.common.data_classification

# Purpose:
# Enforce approved DataClassification values.
#
# Scope:
# Terraform plan JSON only.
#
# Approved classifications:
# - public
# - internal
# - confidential
# - restricted
#
# This supports compliance-aligned controls such as HIPAA, SOC2, audit,
# encryption requirements, public exposure controls, and retention policies.

allowed_classifications := {
  "public",
  "internal",
  "confidential",
  "restricted",
}

classification_required_types := {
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
  "aws_cloudwatch_log_group",
  "aws_secretsmanager_secret",
  "aws_sqs_queue",
  "aws_sns_topic",
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  classification_required_types[resource.type]

  tags := object.get(resource.change.after, "tags", {})
  classification := object.get(tags, "DataClassification", "")

  classification == ""

  msg := sprintf(
    "%s.%s is missing required DataClassification tag.",
    [resource.type, resource.name],
  )
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  classification_required_types[resource.type]

  tags := object.get(resource.change.after, "tags", {})
  classification := object.get(tags, "DataClassification", "")

  classification != ""
  not allowed_classifications[classification]

  msg := sprintf(
    "%s.%s has invalid DataClassification '%s'. Allowed values: public, internal, confidential, restricted.",
    [resource.type, resource.name, classification],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
