package aws.lambda.tracing_enabled

# Purpose:
# Enforce AWS X-Ray tracing for Lambda functions.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Lambda functions must enable tracing_config.
# - tracing_config.mode must be Active.
# - Tracing supports observability, latency investigation, and distributed debugging.
#
# Note:
# X-Ray encryption, sampling rules, and centralized observability integration
# can be governed separately later.

deny[msg] {
  fn := input.resource_changes[_]
  fn.type == "aws_lambda_function"
  fn.mode == "managed"
  not is_delete(fn)

  tracing_config := object.get(fn.change.after, "tracing_config", [])

  count(tracing_config) == 0

  msg := sprintf(
    "aws_lambda_function.%s must define tracing_config with mode = Active.",
    [fn.name],
  )
}

deny[msg] {
  fn := input.resource_changes[_]
  fn.type == "aws_lambda_function"
  fn.mode == "managed"
  not is_delete(fn)

  tracing_config := object.get(fn.change.after, "tracing_config", [])
  count(tracing_config) > 0

  mode := object.get(tracing_config[0], "mode", "")

  mode != "Active"

  msg := sprintf(
    "aws_lambda_function.%s tracing_config.mode must be Active.",
    [fn.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}