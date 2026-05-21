package aws.waf.managed_rules_required

# Purpose:
# Enforce AWS WAF managed rule baseline.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - WAFv2 Web ACLs must define at least one rule.
# - Web ACLs must include approved AWS Managed Rules.
# - Empty Web ACLs are not allowed.
#
# Note:
# This policy validates baseline WAF protection.
# Advanced controls such as Bot Control, rate-based rules, geo restrictions,
# custom allowlists, and environment-specific rule groups can be added later.

approved_managed_rule_groups := {
  "AWSManagedRulesCommonRuleSet",
  "AWSManagedRulesKnownBadInputsRuleSet",
  "AWSManagedRulesSQLiRuleSet",
  "AWSManagedRulesAmazonIpReputationList",
}

deny[msg] {
  web_acl := input.resource_changes[_]
  web_acl.type == "aws_wafv2_web_acl"
  web_acl.mode == "managed"
  not is_delete(web_acl)

  rules := object.get(web_acl.change.after, "rule", [])

  count(rules) == 0

  msg := sprintf(
    "aws_wafv2_web_acl.%s must define at least one managed rule group.",
    [web_acl.name],
  )
}

deny[msg] {
  web_acl := input.resource_changes[_]
  web_acl.type == "aws_wafv2_web_acl"
  web_acl.mode == "managed"
  not is_delete(web_acl)

  rules := object.get(web_acl.change.after, "rule", [])

  not has_approved_managed_rule(rules)

  msg := sprintf(
    "aws_wafv2_web_acl.%s must include at least one approved AWS managed rule group. Approved groups: %v.",
    [web_acl.name, approved_managed_rule_groups],
  )
}

has_approved_managed_rule(rules) {
  rule := rules[_]
  statement := object.get(rule, "statement", [])
  count(statement) > 0

  managed_rule_group_statement := object.get(statement[0], "managed_rule_group_statement", [])
  count(managed_rule_group_statement) > 0

  vendor_name := object.get(managed_rule_group_statement[0], "vendor_name", "")
  name := object.get(managed_rule_group_statement[0], "name", "")

  vendor_name == "AWS"
  approved_managed_rule_groups[name]
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}