package aws.governance.organizations.ou_standards

# Purpose:
# Enforce AWS Organizations OU naming and structure standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Organizational Units must use approved names.
# - OU names must align to enterprise landing zone structure.
# - Uncontrolled OU creation is not allowed.
#
# Note:
# Update approved_ou_names to match your organization.
# This policy prevents random OU sprawl in account vending repositories.

approved_ou_names := {
  "Prod",
  "NonProd",
  "SharedServices",
  "Security",
  "Sandbox",
  "Suspended",
}

deny[msg] {
  ou := input.resource_changes[_]
  ou.type == "aws_organizations_organizational_unit"
  ou.mode == "managed"
  not is_delete(ou)

  name := object.get(ou.change.after, "name", "")

  name == ""

  msg := sprintf(
    "aws_organizations_organizational_unit.%s must define name.",
    [ou.name],
  )
}

deny[msg] {
  ou := input.resource_changes[_]
  ou.type == "aws_organizations_organizational_unit"
  ou.mode == "managed"
  not is_delete(ou)

  name := object.get(ou.change.after, "name", "")

  name != ""
  not approved_ou_names[name]

  msg := sprintf(
    "aws_organizations_organizational_unit.%s uses unapproved OU name '%s'. Approved OU names: %v.",
    [ou.name, name, approved_ou_names],
  )
}

deny[msg] {
  ou := input.resource_changes[_]
  ou.type == "aws_organizations_organizational_unit"
  ou.mode == "managed"
  not is_delete(ou)

  parent_id := object.get(ou.change.after, "parent_id", "")

  parent_id == ""

  msg := sprintf(
    "aws_organizations_organizational_unit.%s must define parent_id.",
    [ou.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}