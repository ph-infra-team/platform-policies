package aws.ecr.lifecycle_policy

# Purpose:
# Enforce lifecycle policy standards for Amazon ECR repositories.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ECR repositories must have lifecycle policies.
# - Lifecycle policies prevent unbounded image growth.
# - Lifecycle policies support cost control and artifact hygiene.
#
# Note:
# This baseline validates that aws_ecr_lifecycle_policy exists in the plan.
# Later versions can parse and enforce exact lifecycle rules such as retaining
# approved release tags and expiring untagged images after a defined period.

ecr_repository_exists {
  repo := input.resource_changes[_]
  repo.type == "aws_ecr_repository"
  repo.mode == "managed"
  not is_delete(repo)
}

ecr_lifecycle_policy_exists {
  policy := input.resource_changes[_]
  policy.type == "aws_ecr_lifecycle_policy"
  policy.mode == "managed"
  not is_delete(policy)
}

deny[msg] {
  ecr_repository_exists
  not ecr_lifecycle_policy_exists

  msg := "ECR repositories must have aws_ecr_lifecycle_policy configured for image lifecycle governance."
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}