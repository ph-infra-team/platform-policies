package aws.governance.organizations.account_vending

# Purpose:
# Enforce AWS account vending standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - AWS accounts must be created through AWS Organizations.
# - New accounts must define name and email.
# - New accounts must be assigned to an approved Organizational Unit.
# - IAM user access to billing must not be enabled.
#
# Note:
# This policy applies to account vending/foundation repositories.
# OU IDs are examples and should be updated to match enterprise AWS Organizations structure.

approved_parent_ou_ids := {
  "ou-xxxx-prod",
  "ou-xxxx-nonprod",
  "ou-xxxx-shared",
  "ou-xxxx-security",
  "ou-xxxx-sandbox",
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  name := object.get(account.change.after, "name", "")

  name == ""

  msg := sprintf(
    "aws_organizations_account.%s must define name.",
    [account.name],
  )
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  email := object.get(account.change.after, "email", "")

  email == ""

  msg := sprintf(
    "aws_organizations_account.%s must define email.",
    [account.name],
  )
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  parent_id := object.get(account.change.after, "parent_id", "")

  parent_id == ""

  msg := sprintf(
    "aws_organizations_account.%s must define parent_id for OU assignment.",
    [account.name],
  )
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  parent_id := object.get(account.change.after, "parent_id", "")

  parent_id != ""
  not approved_parent_ou_ids[parent_id]

  msg := sprintf(
    "aws_organizations_account.%s uses unapproved parent_id '%s'. Approved OU IDs: %v.",
    [account.name, parent_id, approved_parent_ou_ids],
  )
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  iam_user_access_to_billing := object.get(account.change.after, "iam_user_access_to_billing", "")

  iam_user_access_to_billing == "ALLOW"

  msg := sprintf(
    "aws_organizations_account.%s must not allow IAM user access to billing.",
    [account.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}