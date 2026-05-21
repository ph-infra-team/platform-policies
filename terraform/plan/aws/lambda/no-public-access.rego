package aws.lambda.no_public_access

# Purpose:
# Prevent public Lambda invocation permissions.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Lambda permissions must not allow principal '*'.
# - Lambda function URLs must not use authorization_type = NONE.
# - Public Lambda invocation must be fronted by approved ingress such as API Gateway or ALB with WAF.
#
# Note:
# This policy focuses on direct public Lambda exposure.
# API Gateway, ALB, and WAF policies enforce approved public ingress patterns separately.

deny[msg] {
  permission := input.resource_changes[_]
  permission.type == "aws_lambda_permission"
  permission.mode == "managed"
  not is_delete(permission)

  principal := object.get(permission.change.after, "principal", "")

  principal == "*"

  msg := sprintf(
    "aws_lambda_permission.%s must not allow public principal '*'.",
    [permission.name],
  )
}

deny[msg] {
  url := input.resource_changes[_]
  url.type == "aws_lambda_function_url"
  url.mode == "managed"
  not is_delete(url)

  authorization_type := object.get(url.change.after, "authorization_type", "")

  authorization_type == "NONE"

  msg := sprintf(
    "aws_lambda_function_url.%s must not use authorization_type = NONE.",
    [url.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}