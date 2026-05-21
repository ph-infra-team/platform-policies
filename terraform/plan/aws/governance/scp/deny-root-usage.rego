package aws.governance.scp.deny_root_usage

# Purpose:
# Enforce SCP controls that deny root user activity.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - SCP policies must include a deny statement for root user actions.
# - Root account usage must be restricted through AWS Organizations SCPs.
#
# Note:
# This policy validates SCP policy JSON content where available in Terraform plan.
# Exact enterprise SCP documents can be standardized later through approved policy modules.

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

  not has_root_deny_statement(parsed)

  msg := sprintf(
    "aws_organizations_policy.%s must include an SCP deny statement restricting root user activity.",
    [policy.name],
  )
}

has_root_deny_statement(policy) {
  statement := policy.Statement[_]
  effect := object.get(statement, "Effect", "")
  effect == "Deny"

  condition := object.get(statement, "Condition", {})
  arn_like := object.get(condition, "ArnLike", {})
  principal_arn := object.get(arn_like, "aws:PrincipalArn", "")

  contains(principal_arn, ":root")
}

has_root_deny_statement(policy) {
  statement := policy.Statement[_]
  effect := object.get(statement, "Effect", "")
  effect == "Deny"

  condition := object.get(statement, "Condition", {})
  arn_equals := object.get(condition, "ArnEquals", {})
  principal_arn := object.get(arn_equals, "aws:PrincipalArn", "")

  contains(principal_arn, ":root")
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}