package aws.ecr.encryption

# Purpose:
# Enforce encryption standards for Amazon ECR repositories.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ECR repositories must use KMS encryption.
# - AES256/default encryption is not sufficient for enterprise workloads.
# - Repository encryption must define a KMS key.
#
# Note:
# This policy validates ECR repository encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)

  encryption_configuration := object.get(repo.change.after, "encryption_configuration", [])

  count(encryption_configuration) == 0

  msg := sprintf(
    "aws_ecr_repository.%s must define encryption_configuration using KMS.",
    [repo.name],
  )
}

deny[msg] {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)

  encryption_configuration := object.get(repo.change.after, "encryption_configuration", [])
  count(encryption_configuration) > 0

  encryption_type := object.get(encryption_configuration[0], "encryption_type", "")

  encryption_type != "KMS"

  msg := sprintf(
    "aws_ecr_repository.%s must use encryption_configuration.encryption_type = KMS.",
    [repo.name],
  )
}

deny[msg] {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)

  encryption_configuration := object.get(repo.change.after, "encryption_configuration", [])
  count(encryption_configuration) > 0

  encryption_type := object.get(encryption_configuration[0], "encryption_type", "")
  kms_key := object.get(encryption_configuration[0], "kms_key", "")

  encryption_type == "KMS"
  kms_key == ""

  msg := sprintf(
    "aws_ecr_repository.%s must define encryption_configuration.kms_key for customer-managed KMS encryption.",
    [repo.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}