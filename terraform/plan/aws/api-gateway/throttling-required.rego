package aws.api_gateway.throttling_required

# Purpose:
# Enforce API Gateway throttling standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - API Gateway REST APIs must define throttling through usage plans.
# - Usage plans must define throttle_settings.
# - Burst and rate limits must be greater than zero.
#
# Note:
# This policy prevents unlimited API consumption and protects backend systems.
# HTTP API route-level throttling can be added later based on enterprise patterns.

deny[msg] {
  usage_plan := input.resource_changes[_]
  usage_plan.type == "aws_api_gateway_usage_plan"
  usage_plan.mode == "managed"
  not is_delete(usage_plan)

  throttle_settings := object.get(usage_plan.change.after, "throttle_settings", [])

  count(throttle_settings) == 0

  msg := sprintf(
    "aws_api_gateway_usage_plan.%s must define throttle_settings.",
    [usage_plan.name],
  )
}

deny[msg] {
  usage_plan := input.resource_changes[_]
  usage_plan.type == "aws_api_gateway_usage_plan"
  usage_plan.mode == "managed"
  not is_delete(usage_plan)

  throttle_settings := object.get(usage_plan.change.after, "throttle_settings", [])
  count(throttle_settings) > 0

  burst_limit := object.get(throttle_settings[0], "burst_limit", 0)

  burst_limit <= 0

  msg := sprintf(
    "aws_api_gateway_usage_plan.%s must define throttle_settings.burst_limit greater than 0.",
    [usage_plan.name],
  )
}

deny[msg] {
  usage_plan := input.resource_changes[_]
  usage_plan.type == "aws_api_gateway_usage_plan"
  usage_plan.mode == "managed"
  not is_delete(usage_plan)

  throttle_settings := object.get(usage_plan.change.after, "throttle_settings", [])
  count(throttle_settings) > 0

  rate_limit := object.get(throttle_settings[0], "rate_limit", 0)

  rate_limit <= 0

  msg := sprintf(
    "aws_api_gateway_usage_plan.%s must define throttle_settings.rate_limit greater than 0.",
    [usage_plan.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}