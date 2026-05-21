package aws.governance.organizations.org_structure

# Purpose:
# Enforce AWS Organizations structural standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Organization must enable all features.
# - Organization must define approved service access principals.
# - Policy types must include SERVICE_CONTROL_POLICY.
#
# Note:
# This policy applies to AWS Organizations management/foundation repositories.
# Delegated admin registration can be added later for GuardDuty, Security Hub,
# Config Aggregator, IAM Access Analyzer, and Firewall Manager.

required_policy_types := {
  "SERVICE_CONTROL_POLICY",
}

required_service_access_principals := {
  "cloudtrail.amazonaws.com",
  "config.amazonaws.com",
  "guardduty.amazonaws.com",
  "securityhub.amazonaws.com",
  "access-analyzer.amazonaws.com",
}

deny[msg] {
  org := input.resource_changes[_]
  org.type == "aws_organizations_organization"
  org.mode == "managed"
  not is_delete(org)

  feature_set := object.get(org.change.after, "feature_set", "")

  feature_set != "ALL"

  msg := sprintf(
    "aws_organizations_organization.%s must set feature_set = ALL.",
    [org.name],
  )
}

deny[msg] {
  org := input.resource_changes[_]
  org.type == "aws_organizations_organization"
  org.mode == "managed"
  not is_delete(org)

  enabled_policy_types := object.get(org.change.after, "enabled_policy_types", [])

  missing := required_policy_types - {policy_type | policy_type := enabled_policy_types[_]}

  count(missing) > 0

  msg := sprintf(
    "aws_organizations_organization.%s must enable required policy types. Missing: %v.",
    [org.name, missing],
  )
}

deny[msg] {
  org := input.resource_changes[_]
  org.type == "aws_organizations_organization"
  org.mode == "managed"
  not is_delete(org)

  aws_service_access_principals := object.get(org.change.after, "aws_service_access_principals", [])

  missing := required_service_access_principals - {principal | principal := aws_service_access_principals[_]}

  count(missing) > 0

  msg := sprintf(
    "aws_organizations_organization.%s must enable required service access principals. Missing: %v.",
    [org.name, missing],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}