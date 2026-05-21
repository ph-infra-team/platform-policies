package aws.alb.waf_required

# Purpose:
# Enforce AWS WAF protection for Application Load Balancers.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Application Load Balancers must be protected by AWS WAF.
# - Terraform plans containing ALBs must include aws_wafv2_web_acl_association.
#
# Note:
# This baseline validates WAF association presence in the same plan.
# Later versions can validate exact ALB ARN association and approved managed rule groups.

application_load_balancer_exists {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "application"
}

waf_association_exists {
  waf := input.resource_changes[_]
  waf.type == "aws_wafv2_web_acl_association"
  waf.mode == "managed"
  not is_delete(waf)
}

deny[msg] {
  application_load_balancer_exists
  not waf_association_exists

  msg := "Application Load Balancers must be associated with AWS WAF using aws_wafv2_web_acl_association."
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}