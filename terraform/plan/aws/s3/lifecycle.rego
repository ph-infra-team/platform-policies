package aws.s3.lifecycle

# Purpose:
# Enforce lifecycle management on S3 buckets.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# S3 buckets must define lifecycle rules to control cost,
# clean incomplete multipart uploads, and manage old object versions.

deny[msg] {
  bucket := input.resource_changes[_]
  bucket.type == "aws_s3_bucket"
  bucket.mode == "managed"
  not is_delete(bucket)

  not bucket_has_lifecycle(bucket.name)

  msg := sprintf(
    "aws_s3_bucket.%s must have aws_s3_bucket_lifecycle_configuration.",
    [bucket.name],
  )
}

deny[msg] {
  lifecycle := input.resource_changes[_]
  lifecycle.type == "aws_s3_bucket_lifecycle_configuration"
  lifecycle.mode == "managed"
  not is_delete(lifecycle)

  not lifecycle_has_enabled_rule(lifecycle)

  msg := sprintf(
    "aws_s3_bucket_lifecycle_configuration.%s must include at least one enabled lifecycle rule.",
    [lifecycle.name],
  )
}

deny[msg] {
  lifecycle := input.resource_changes[_]
  lifecycle.type == "aws_s3_bucket_lifecycle_configuration"
  lifecycle.mode == "managed"
  not is_delete(lifecycle)

  rule := lifecycle.change.after.rule[_]
  object.get(rule, "status", "") == "Enabled"

  not rule.abort_incomplete_multipart_upload

  msg := sprintf(
    "aws_s3_bucket_lifecycle_configuration.%s must configure abort_incomplete_multipart_upload.",
    [lifecycle.name],
  )
}

deny[msg] {
  lifecycle := input.resource_changes[_]
  lifecycle.type == "aws_s3_bucket_lifecycle_configuration"
  lifecycle.mode == "managed"
  not is_delete(lifecycle)

  rule := lifecycle.change.after.rule[_]
  object.get(rule, "status", "") == "Enabled"

  not rule.noncurrent_version_expiration

  msg := sprintf(
    "aws_s3_bucket_lifecycle_configuration.%s must configure noncurrent_version_expiration.",
    [lifecycle.name],
  )
}

bucket_has_lifecycle(bucket_name) {
  lifecycle := input.resource_changes[_]
  lifecycle.type == "aws_s3_bucket_lifecycle_configuration"
  lifecycle.mode == "managed"
  not is_delete(lifecycle)
  lifecycle.name == bucket_name
}

lifecycle_has_enabled_rule(lifecycle) {
  rule := lifecycle.change.after.rule[_]
  object.get(rule, "status", "") == "Enabled"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}