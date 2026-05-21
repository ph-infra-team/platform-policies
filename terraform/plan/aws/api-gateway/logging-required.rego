package aws.api_gateway.logging_required

# Purpose:
# Enforce API Gateway logging standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - API Gateway stages must enable access logging.
# - API Gateway stages must define access_log_settings.
# - Execution logging/metrics can be expanded later for REST API stages.
#
# Note:
# This policy focuses on stage-level access logging because it provides
# auditability for API requests, response codes, latency, and client activity.

deny[msg] {
  stage := input.resource_changes[_]
  stage.type == "aws_api_gateway_stage"
  stage.mode == "managed"
  not is_delete(stage)

  access_log_settings := object.get(stage.change.after, "access_log_settings", [])

  count(access_log_settings) == 0

  msg := sprintf(
    "aws_api_gateway_stage.%s must define access_log_settings for API access logging.",
    [stage.name],
  )
}

deny[msg] {
  stage := input.resource_changes[_]
  stage.type == "aws_apigatewayv2_stage"
  stage.mode == "managed"
  not is_delete(stage)

  access_log_settings := object.get(stage.change.after, "access_log_settings", [])

  count(access_log_settings) == 0

  msg := sprintf(
    "aws_apigatewayv2_stage.%s must define access_log_settings for API access logging.",
    [stage.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}