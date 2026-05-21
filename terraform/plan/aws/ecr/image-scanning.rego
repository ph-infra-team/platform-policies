package aws.ecr.image_scanning

# Purpose:
# Enforce image scanning standards for Amazon ECR repositories.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ECR repositories must enable scan_on_push.
# - Repositories must use immutable image tags.
# - Mutable tags are not allowed for enterprise artifact governance.
#
# Note:
# scan_on_push provides baseline vulnerability detection.
# Advanced scanning with Amazon Inspector can be governed separately later.

deny[msg] {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)

  image_scanning_configuration := object.get(repo.change.after, "image_scanning_configuration", [])

  count(image_scanning_configuration) == 0

  msg := sprintf(
    "aws_ecr_repository.%s must define image_scanning_configuration with scan_on_push enabled.",
    [repo.name],
  )
}

deny[msg] {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)

  image_scanning_configuration := object.get(repo.change.after, "image_scanning_configuration", [])
  count(image_scanning_configuration) > 0

  scan_on_push := object.get(image_scanning_configuration[0], "scan_on_push", false)

  scan_on_push != true

  msg := sprintf(
    "aws_ecr_repository.%s must set image_scanning_configuration.scan_on_push = true.",
    [repo.name],
  )
}

deny[msg] {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)

  image_tag_mutability := object.get(repo.change.after, "image_tag_mutability", "")

  image_tag_mutability != "IMMUTABLE"

  msg := sprintf(
    "aws_ecr_repository.%s must set image_tag_mutability = IMMUTABLE.",
    [repo.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}