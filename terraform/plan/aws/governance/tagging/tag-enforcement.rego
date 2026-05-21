package aws.governance.tagging.tag_enforcement

# Purpose:
# Enforce AWS Organizations tag policy usage.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Governance plans must define AWS Organizations tag policies.
# - Tag policies must be SERVICE_CONTROL_POLICY-separated and use TAG_POLICY type.
# - Tag policies must be attached to target roots, OUs, or accounts.
#
# Note:
# This policy validates organization-wide tag governance.
# Resource-level tags are enforced separately through common and service-specific policies.

tag_policy_exists {
  policy := input.resource_changes[_]
  policy.type == "aws_organizations_policy"
  policy.mode == "managed"
  not is_delete(policy)

  policy_type := object.get(policy.change.after, "type", "")
  policy_type == "TAG_POLICY"
}

tag_policy_attachment_exists {
  attachment := input.resource_changes[_]
  attachment.type == "aws_organizations_policy_attachment"
  attachment.mode == "managed"
  not is_delete(attachment)
}

deny[msg] {
  organization_governance_plan
  not tag_policy_exists

  msg := "Governance baseline must define at least one aws_organizations_policy with type = TAG_POLICY."
}

deny[msg] {
  tag_policy_exists
  not tag_policy_attachment_exists

  msg := "TAG_POLICY must be attached using aws_organizations_policy_attachment."
}

deny[msg] {
  policy := input.resource_changes[_]
  policy.type == "aws_organizations_policy"
  policy.mode == "managed"
  not is_delete(policy)

  policy_type := object.get(policy.change.after, "type", "")
  policy_type == "TAG_POLICY"

  content := object.get(policy.change.after, "content", "")

  content == ""

  msg := sprintf(
    "aws_organizations_policy.%s with type TAG_POLICY must define content.",
    [policy.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}

organization_governance_plan {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)
  organization_governance_resource_types[resource.type]
}

organization_governance_resource_types := {
  "aws_organizations_organization",
  "aws_organizations_organizational_unit",
  "aws_organizations_account",
  "aws_organizations_policy",
  "aws_organizations_policy_attachment",
}
