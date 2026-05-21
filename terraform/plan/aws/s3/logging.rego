package aws.s3.logging

# Purpose:
# Enforce S3 server access logging.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# S3 buckets should send access logs to a dedicated logging bucket.
#
# Note:
# Some temporary validation buckets may be exempted later using an approved
# exception mechanism. Do not hardcode exceptions directly in policy.

deny[msg] {
  bucket := input.resource_changes[_]
  bucket.type == "aws_s3_bucket"
  bucket.mode == "managed"
  not is_delete(bucket)

  not bucket_has_logging(bucket.name)

  msg := sprintf(
    "aws_s3_bucket.%s must have aws_s3_bucket_logging configured.",
    [bucket.name],
  )
}

deny[msg] {
  logging := input.resource_changes[_]
  logging.type == "aws_s3_bucket_logging"
  logging.mode == "managed"
  not is_delete(logging)

  target_bucket := object.get(logging.change.after, "target_bucket", "")

  target_bucket == ""

  msg := sprintf(
    "aws_s3_bucket_logging.%s must define target_bucket.",
    [logging.name],
  )
}

deny[msg] {
  logging := input.resource_changes[_]
  logging.type == "aws_s3_bucket_logging"
  logging.mode == "managed"
  not is_delete(logging)

  target_prefix := object.get(logging.change.after, "target_prefix", "")

  target_prefix == ""

  msg := sprintf(
    "aws_s3_bucket_logging.%s must define target_prefix.",
    [logging.name],
  )
}

bucket_has_logging(bucket_name) {
  logging := input.resource_changes[_]
  logging.type == "aws_s3_bucket_logging"
  logging.mode == "managed"
  not is_delete(logging)
  logging.name == bucket_name
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}