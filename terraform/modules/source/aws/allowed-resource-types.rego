package modules.source.aws.allowed_resource_types

# Purpose:
# AWS module repositories are allowed to define approved provider resources.
#
# Scope:
# Terraform module source validation.
#
# Enterprise rules:
# - AWS module repositories may define AWS resources.
# - Utility providers such as random, time, and tls are allowed.
# - Non-approved provider resources are denied.
#
# Note:
# This policy validates top-level Terraform resource types only.
# It must not treat nested attributes like bucket, tags, lifecycle, rule,
# depends_on, count, or dynamic as Terraform resources.

allowed_resource_prefixes := {
  "aws_",
  "random_",
  "time_",
  "tls_",
}

deny[msg] {
  resources := object.get(input, "resource", {})
  resource_type := object.keys(resources)[_]

  not allowed_resource_type(resource_type)

  msg := sprintf(
    "Resource type '%s' is not allowed in AWS Terraform module repositories.",
    [resource_type],
  )
}

allowed_resource_type(resource_type) {
  prefix := allowed_resource_prefixes[_]
  startswith(resource_type, prefix)
}