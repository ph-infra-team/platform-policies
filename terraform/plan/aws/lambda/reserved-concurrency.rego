package aws.lambda.reserved_concurrency

# Purpose:
# Enforce Lambda reserved concurrency standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Lambda functions must define reserved_concurrent_executions.
# - Reserved concurrency must not be unlimited.
# - Reserved concurrency protects downstream services from uncontrolled scaling.
#
# Note:
# The minimum and maximum values can be tuned by workload tier.
# This baseline requires explicit concurrency governance for every Lambda function.

deny[msg] {
  fn := input.resource_changes[_]
  fn.type == "aws_lambda_function"
  fn.mode == "managed"
  not is_delete(fn)

  reserved := object.get(fn.change.after, "reserved_concurrent_executions", null)

  reserved == null

  msg := sprintf(
    "aws_lambda_function.%s must define reserved_concurrent_executions.",
    [fn.name],
  )
}

deny[msg] {
  fn := input.resource_changes[_]
  fn.type == "aws_lambda_function"
  fn.mode == "managed"
  not is_delete(fn)

  reserved := object.get(fn.change.after, "reserved_concurrent_executions", null)

  reserved == -1

  msg := sprintf(
    "aws_lambda_function.%s must not use unlimited reserved_concurrent_executions = -1.",
    [fn.name],
  )
}

deny[msg] {
  fn := input.resource_changes[_]
  fn.type == "aws_lambda_function"
  fn.mode == "managed"
  not is_delete(fn)

  reserved := object.get(fn.change.after, "reserved_concurrent_executions", null)

  reserved != null
  reserved < 1

  msg := sprintf(
    "aws_lambda_function.%s reserved_concurrent_executions must be greater than 0.",
    [fn.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}