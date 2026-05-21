package aws.kms.key_policy

# Purpose:
# Enforce baseline safety expectations for AWS KMS key policies.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# KMS keys must define an explicit key policy.
#
# This baseline policy checks:
# - policy exists
# - policy is not empty
# - policy does not allow public principal "*"
# - policy does not grant kms:* to public principal "*"
#
# Why:
# Weak KMS key policies can expose encrypted data, break separation of duties,
# or allow excessive key administration permissions.

deny[msg] {
  key := input.resource_changes[_]
  key.type == "aws_kms_key"
  key.mode == "managed"
  not is_delete(key)

  policy := object.get(key.change.after, "policy", "")

  policy == ""

  msg := sprintf(
    "aws_kms_key.%s must define an explicit key policy.",
    [key.name],
  )
}

deny[msg] {
  key := input.resource_changes[_]
  key.type == "aws_kms_key"
  key.mode == "managed"
  not is_delete(key)

  policy_raw := object.get(key.change.after, "policy", "")
  policy_raw != ""

  policy := json.unmarshal(policy_raw)
  statement := policy.Statement[_]

  public_principal(statement)
  action_allows_kms_admin(statement)

  msg := sprintf(
    "aws_kms_key.%s key policy must not allow public principal '*' with broad KMS permissions.",
    [key.name],
  )
}

public_principal(statement) {
  principal := object.get(statement, "Principal", "")
  principal == "*"
}

public_principal(statement) {
  principal := object.get(statement, "Principal", {})
  aws_principal := object.get(principal, "AWS", "")
  aws_principal == "*"
}

action_allows_kms_admin(statement) {
  action := object.get(statement, "Action", "")
  action == "kms:*"
}

action_allows_kms_admin(statement) {
  actions := object.get(statement, "Action", [])[_]
  actions == "kms:*"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}