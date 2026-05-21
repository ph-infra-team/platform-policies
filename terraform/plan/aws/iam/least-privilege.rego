package aws.iam.least_privilege

# Purpose:
# Enforce baseline least-privilege IAM standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# IAM policies should not grant broad administrator access or sensitive
# privilege-escalation permissions unless explicitly approved.
#
# This policy blocks:
# - AdministratorAccess managed policy attachment
# - iam:PassRole on Resource "*"
# - sts:AssumeRole on Resource "*"
# - permissions boundary deletion/change permissions
# - broad IAM administration actions

deny[msg] {
  attachment := input.resource_changes[_]
  attachment.mode == "managed"
  not is_delete(attachment)
  iam_policy_attachment_type(attachment.type)

  policy_arn := object.get(attachment.change.after, "policy_arn", "")

  administrator_access_policy(policy_arn)

  msg := sprintf(
    "%s.%s must not attach AWS managed AdministratorAccess policy.",
    [attachment.type, attachment.name],
  )
}

deny[msg] {
  policy_resource := input.resource_changes[_]
  policy_resource.mode == "managed"
  not is_delete(policy_resource)
  iam_inline_policy_type(policy_resource.type)

  policy_raw := object.get(policy_resource.change.after, "policy", "")
  policy_raw != ""

  policy := json.unmarshal(policy_raw)
  statement := policy.Statement[_]

  effect_allow(statement)
  action_matches(statement, "iam:PassRole")
  resource_is_wildcard(statement)

  msg := sprintf(
    "%s.%s must not allow iam:PassRole on Resource '*'. Scope PassRole to approved role ARNs.",
    [policy_resource.type, policy_resource.name],
  )
}

deny[msg] {
  policy_resource := input.resource_changes[_]
  policy_resource.mode == "managed"
  not is_delete(policy_resource)
  iam_inline_policy_type(policy_resource.type)

  policy_raw := object.get(policy_resource.change.after, "policy", "")
  policy_raw != ""

  policy := json.unmarshal(policy_raw)
  statement := policy.Statement[_]

  effect_allow(statement)
  action_matches(statement, "sts:AssumeRole")
  resource_is_wildcard(statement)

  msg := sprintf(
    "%s.%s must not allow sts:AssumeRole on Resource '*'. Scope AssumeRole to approved role ARNs.",
    [policy_resource.type, policy_resource.name],
  )
}

deny[msg] {
  policy_resource := input.resource_changes[_]
  policy_resource.mode == "managed"
  not is_delete(policy_resource)
  iam_inline_policy_type(policy_resource.type)

  policy_raw := object.get(policy_resource.change.after, "policy", "")
  policy_raw != ""

  policy := json.unmarshal(policy_raw)
  statement := policy.Statement[_]

  effect_allow(statement)
  dangerous_iam_admin_action(statement)
  resource_is_wildcard(statement)

  msg := sprintf(
    "%s.%s grants sensitive IAM administration permissions on Resource '*'. Scope permissions and require platform approval.",
    [policy_resource.type, policy_resource.name],
  )
}

iam_policy_attachment_type(resource_type) {
  resource_type == "aws_iam_policy_attachment"
}

administrator_access_policy(policy_arn) {
  endswith(policy_arn, "arn:aws:iam::aws:policy/AdministratorAccess")
}

administrator_access_policy(policy_arn) {
  endswith(policy_arn, "AdministratorAccess")
}

iam_policy_attachment_type(resource_type) {
  resource_type == "aws_iam_role_policy_attachment"
}

iam_policy_attachment_type(resource_type) {
  resource_type == "aws_iam_user_policy_attachment"
}

iam_policy_attachment_type(resource_type) {
  resource_type == "aws_iam_group_policy_attachment"
}

iam_inline_policy_type(resource_type) {
  resource_type == "aws_iam_policy"
}

iam_inline_policy_type(resource_type) {
  resource_type == "aws_iam_role_policy"
}

iam_inline_policy_type(resource_type) {
  resource_type == "aws_iam_user_policy"
}

iam_inline_policy_type(resource_type) {
  resource_type == "aws_iam_group_policy"
}

effect_allow(statement) {
  lower(object.get(statement, "Effect", "")) == "allow"
}

action_matches(statement, expected) {
  action := object.get(statement, "Action", "")
  lower(action) == lower(expected)
}

action_matches(statement, expected) {
  actions := object.get(statement, "Action", [])[_]
  lower(actions) == lower(expected)
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:*")
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:CreatePolicyVersion")
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:SetDefaultPolicyVersion")
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:AttachRolePolicy")
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:PutRolePolicy")
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:DeleteRolePermissionsBoundary")
}

dangerous_iam_admin_action(statement) {
  action_matches(statement, "iam:PutRolePermissionsBoundary")
}

resource_is_wildcard(statement) {
  resource := object.get(statement, "Resource", "")
  resource == "*"
}

resource_is_wildcard(statement) {
  resources := object.get(statement, "Resource", [])[_]
  resources == "*"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
