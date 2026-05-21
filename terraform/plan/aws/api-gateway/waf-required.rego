package aws.api_gateway.waf_required

# Purpose:
# Enforce WAF association for API Gateway.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Public API Gateway stages must be protected by AWS WAF.
# - Terraform plans containing API Gateway stages must include a WAF Web ACL association.
#
# Note:
# This baseline verifies that WAF association exists in the same plan.
# Later versions can validate exact stage ARN matching and approved WAF rule groups.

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
  waf := input.resource_changes[_]
  waf.type == "aws_wafv2_web_acl_association"
  waf.mode == "managed"
  not is_delete(waf)
}

deny[msg] {
  api_gateway_stage_exists
  not waf_association_exists

  msg := "API Gateway stages must be associated with AWS WAF using aws_wafv2_web_acl_association."
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}