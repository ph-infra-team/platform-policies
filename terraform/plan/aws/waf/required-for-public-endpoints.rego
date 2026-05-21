package aws.waf.required_for_public_endpoints

# Purpose:
# Enforce AWS WAF protection for public ingress endpoints.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Public Application Load Balancers must have WAF association.
# - API Gateway stages must have WAF association.
# - Public ingress must not bypass centralized WAF protection.
#
# Note:
# This policy validates WAF association presence in the Terraform plan.
# Exact ARN matching between WAF association and target resource can be added later.

public_alb_exists {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")
  internal := object.get(lb.change.after, "internal", true)

  load_balancer_type == "application"
  internal == false
}

api_gateway_stage_exists {
  stage := input.resource_changes[_]
  stage.type == "aws_api_gateway_stage"
  stage.mode == "managed"
  not is_delete(stage)
}

api_gateway_stage_exists {
  stage := input.resource_changes[_]
  stage.type == "aws_apigatewayv2_stage"
  stage.mode == "managed"
  not is_delete(stage)
}

waf_association_exists {
  association := input.resource_changes[_]
  association.type == "aws_wafv2_web_acl_association"
  association.mode == "managed"
  not is_delete(association)
}

deny[msg] {
  public_alb_exists
  not waf_association_exists

  msg := "Public Application Load Balancers must be associated with AWS WAF using aws_wafv2_web_acl_association."
}

deny[msg] {
  api_gateway_stage_exists
  not waf_association_exists

  msg := "API Gateway stages must be associated with AWS WAF using aws_wafv2_web_acl_association."
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}