package aws.lambda.environment_secrets

# Purpose:
# Prevent hardcoded secrets in AWS Lambda environment variables.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Lambda environment variables must not contain secret-like keys.
# - Secrets must be stored in AWS Secrets Manager, SSM Parameter Store, or approved secret platforms.
# - Lambda should receive references to secrets, not raw secret values.
#
# Note:
# This policy checks environment variable names for secret indicators.
# Value inspection may be limited because Terraform plan JSON can mark values as sensitive.

secret_key_patterns := [
  "password",
  "passwd",
  "pwd",
  "secret",
  "token",
  "apikey",
  "api_key",
  "accesskey",
  "access_key",
  "privatekey",
  "private_key",
  "clientsecret",
  "client_secret",
]

deny[msg] {
  fn := input.resource_changes[_]
  fn.type == "aws_lambda_function"
  fn.mode == "managed"
  not is_delete(fn)

  environment := object.get(fn.change.after, "environment", [])
  count(environment) > 0

  variables := object.get(environment[0], "variables", {})
  key := object.keys(variables)[_]
  lower_key := lower(key)

  pattern := secret_key_patterns[_]
  contains(lower_key, pattern)

  msg := sprintf(
    "aws_lambda_function.%s environment variable '%s' appears to contain secret material. Store secrets in an approved secrets platform and reference them securely.",
    [fn.name, key],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}