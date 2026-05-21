package aws.iam.no_wildcards

# Purpose:
# Prevent dangerous wildcard IAM permissions.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# IAM policies must avoid broad wildcard actions and wildcard resources.
#
# This policy evaluates:
# - aws_iam_policy
# - aws_iam_role_policy
# - aws_iam_user_policy
# - aws_iam_group_policy

iam_policy_resource_types := {
  "aws_iam_policy",
  "aws_iam_role_policy",
  "aws_iam_user_policy",
  "aws_iam_group_policy",
}

deny[msg] {
  policy_resource := input.resource_changes[_]
  policy_resource.mode == "managed"
  not is_delete(policy_resource)
  iam_policy_resource_types[policy_resource.type]

  policy_raw := object.get(policy_resource.change.after, "policy", "")
  policy_raw != ""

  policy := json.unmarshal(policy_raw)
  statement := policy.Statement[_]

  effect_allow(statement)
  has_wildcard_action(statement)
  has_wildcard_resource(statement)

  msg := sprintf(
    "%s.%s contains Allow with wildcard Action and wildcard Resource. Use least-privilege IAM permissions.",
    [policy_resource.type, policy_resource.name],
  )
}

effect_allow(statement) {
  lower(object.get(statement, "Effect", "")) == "allow"
}

has_wildcard_action(statement) {
  action := object.get(statement, "Action", "")
  action == "*"
}

has_wildcard_action(statement) {
  action := object.get(statement, "Action", "")
  action == "*:*"
}

has_wildcard_action(statement) {
  actions := object.get(statement, "Action", [])[_]
  actions == "*"
}

has_wildcard_action(statement) {
  actions := object.get(statement, "Action", [])[_]
  actions == "*:*"
}

has_wildcard_resource(statement) {
  resource := object.get(statement, "Resource", "")
  resource == "*"
}

has_wildcard_resource(statement) {
  resources := object.get(statement, "Resource", [])[_]
  resources == "*"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}