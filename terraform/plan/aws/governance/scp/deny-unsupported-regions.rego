package aws.governance.scp.deny_unsupported_regions

# Purpose:
# Enforce SCP controls that deny unsupported AWS regions.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - SCP policies must restrict usage to approved AWS regions.
# - Policies must include aws:RequestedRegion condition controls.
# - Unsupported regions must be denied by default.
#
# Note:
# This validates that region restriction exists in SCP content.
# Approved region values should align with terraform/plan/aws/common/approved-regions.rego.

deny[msg] {
  policy := input.resource_changes[_]
  policy.type == "aws_organizations_policy"
  policy.mode == "managed"
  not is_delete(policy)

  policy_type := object.get(policy.change.after, "type", "")
  policy_type == "SERVICE_CONTROL_POLICY"

  content := object.get(policy.change.after, "content", "")
  content != ""

  parsed := json.unmarshal(content)

  not has_requested_region_deny(parsed)

  msg := sprintf(
    "aws_organizations_policy.%s must include aws:RequestedRegion deny controls for unsupported regions.",
    [policy.name],
  )
}

has_requested_region_deny(policy) {
  statement := policy.Statement[_]
  effect := object.get(statement, "Effect", "")
  effect == "Deny"

  condition := object.get(statement, "Condition", {})

  has_requested_region_condition(condition)
}

has_requested_region_condition(condition) {
  string_not_equals := object.get(condition, "StringNotEquals", {})
  object.get(string_not_equals, "aws:RequestedRegion", null) != null
}

has_requested_region_condition(condition) {
  string_not_equals_if_exists := object.get(condition, "StringNotEqualsIfExists", {})
  object.get(string_not_equals_if_exists, "aws:RequestedRegion", null) != null
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}