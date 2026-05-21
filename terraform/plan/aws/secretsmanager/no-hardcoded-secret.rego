package aws.secretsmanager.no_hardcoded_secret

# Purpose:
# Prevent hardcoded secret values in Terraform plans.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - aws_secretsmanager_secret_version must not contain plaintext secret_string.
# - Secret values must come from approved runtime secret injection workflows.
# - Terraform state must not become the system of record for secret material.
#
# Note:
# Even if Terraform marks secret_string as sensitive, storing secret values through
# Terraform can still create state governance risk. Enterprise platforms should
# create the secret container with Terraform and populate values through approved
# secret operations, rotation Lambdas, Vault, CyberArk, or break-glass workflows.

deny[msg] {
  version := input.resource_changes[_]
  version.type == "aws_secretsmanager_secret_version"
  version.mode == "managed"
  not is_delete(version)

  secret_string := object.get(version.change.after, "secret_string", "")

  secret_string != ""

  msg := sprintf(
    "aws_secretsmanager_secret_version.%s must not define plaintext secret_string in Terraform.",
    [version.name],
  )
}

deny[msg] {
  version := input.resource_changes[_]
  version.type == "aws_secretsmanager_secret_version"
  version.mode == "managed"
  not is_delete(version)

  secret_binary := object.get(version.change.after, "secret_binary", "")

  secret_binary != ""

  msg := sprintf(
    "aws_secretsmanager_secret_version.%s must not define secret_binary in Terraform.",
    [version.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}