package aws.governance.scp.restrict_services

# Purpose:
# Enforce SCP service restriction baseline.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - SCP policies must include explicit deny controls for restricted services.
# - Restricted services should not be usable unless approved by platform/security governance.
#
# Note:
# This policy validates presence of deny statements in SCP content.
# The restricted_services list should be customized to your enterprise standards.

restricted_services := {
  "organizations:LeaveOrganization",
  "account:CloseAccount",
  "iam:CreateUser",
  "iam:CreateAccessKey",
}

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

  missing := restricted_services - denied_actions(parsed)

  count(missing) > 0

  msg := sprintf(
    "aws_organizations_policy.%s SCP is missing deny controls for restricted actions: %v.",
    [policy.name, missing],
  )
}

denied_actions(policy) := actions {
  actions := {action |
    statement := policy.Statement[_]
    object.get(statement, "Effect", "") == "Deny"
    action := normalize_actions(object.get(statement, "Action", []))[_]
  }
}

normalize_actions(action) := actions {
  is_string(action)
  actions := [action]
}

normalize_actions(action) := actions {
  is_array(action)
  actions := action
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}