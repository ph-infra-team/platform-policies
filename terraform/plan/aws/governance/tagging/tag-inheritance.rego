package aws.governance.tagging.tag_inheritance

# Purpose:
# Enforce account-level inherited tag standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - AWS Organizations accounts must carry inherited governance tags.
# - Account tags must include business, environment, ownership, and compliance metadata.
# - Account vending must not create unclassified accounts.
#
# Note:
# This applies mainly to account vending repositories.
# Individual workload resources still use aws.common.required_tags.

required_account_tags := {
  "Environment",
  "AccountType",
  "Owner",
  "CostCenter",
  "BusinessUnit",
  "ManagedBy",
  "DataClassification",
}

approved_account_types := {
  "prod",
  "nonprod",
  "shared",
  "security",
  "sandbox",
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  tags := object.get(account.change.after, "tags", {})

  missing := required_account_tags - object.keys(tags)

  count(missing) > 0

  msg := sprintf(
    "aws_organizations_account.%s is missing required inherited account tags: %v.",
    [account.name, missing],
  )
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  tags := object.get(account.change.after, "tags", {})
  account_type := lower(object.get(tags, "AccountType", ""))

  account_type != ""
  not approved_account_types[account_type]

  msg := sprintf(
    "aws_organizations_account.%s has invalid AccountType tag '%s'. Approved values: %v.",
    [account.name, account_type, approved_account_types],
  )
}

deny[msg] {
  account := input.resource_changes[_]
  account.type == "aws_organizations_account"
  account.mode == "managed"
  not is_delete(account)

  tags := object.get(account.change.after, "tags", {})
  managed_by := object.get(tags, "ManagedBy", "")

  managed_by != "Terraform"

  msg := sprintf(
    "aws_organizations_account.%s must set ManagedBy tag to Terraform.",
    [account.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}