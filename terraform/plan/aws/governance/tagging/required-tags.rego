package aws.governance.tagging.required_tags

# Purpose:
# Enforce required enterprise tags for governance-managed AWS resources.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Governance resources must include mandatory enterprise tags where supported.
# - Required tags support ownership, cost allocation, auditability, and compliance.
#
# Note:
# This policy is governance-specific.
# General workload resource tagging is enforced separately under aws.common.required_tags.

required_tags := {
  "Environment",
  "Owner",
  "CostCenter",
  "Application",
  "ManagedBy",
  "DataClassification",
}

taggable_governance_resource_types := {
  "aws_organizations_account",
  "aws_backup_vault",
  "aws_cloudtrail",
  "aws_config_configuration_recorder",
  "aws_guardduty_detector",
  "aws_securityhub_account",
}

deny[msg] {
  resource := input.resource_changes[_]
  taggable_governance_resource_types[resource.type]
  resource.mode == "managed"
  not is_delete(resource)

  tags := object.get(resource.change.after, "tags", {})

  missing := required_tags - object.keys(tags)

  count(missing) > 0

  msg := sprintf(
    "%s.%s is missing required governance tags: %v.",
    [resource.type, resource.name, missing],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}