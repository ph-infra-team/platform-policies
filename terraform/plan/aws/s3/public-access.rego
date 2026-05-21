package aws.s3.public_access

# Purpose:
# Enforce S3 public access block on all buckets.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# All four public access block settings must be true.

deny[msg] {
  bucket := input.resource_changes[_]
  bucket.type == "aws_s3_bucket"
  bucket.mode == "managed"
  not is_delete(bucket)

  not bucket_has_public_access_block(bucket.name)

  msg := sprintf(
    "aws_s3_bucket.%s must have aws_s3_bucket_public_access_block.",
    [bucket.name],
  )
}

deny[msg] {
  pab := input.resource_changes[_]
  pab.type == "aws_s3_bucket_public_access_block"
  pab.mode == "managed"
  not is_delete(pab)

  after := pab.change.after
  not after.block_public_acls

  msg := sprintf(
    "aws_s3_bucket_public_access_block.%s must set block_public_acls=true.",
    [pab.name],
  )
}

deny[msg] {
  pab := input.resource_changes[_]
  pab.type == "aws_s3_bucket_public_access_block"
  pab.mode == "managed"
  not is_delete(pab)

  after := pab.change.after
  not after.block_public_policy

  msg := sprintf(
    "aws_s3_bucket_public_access_block.%s must set block_public_policy=true.",
    [pab.name],
  )
}

deny[msg] {
  pab := input.resource_changes[_]
  pab.type == "aws_s3_bucket_public_access_block"
  pab.mode == "managed"
  not is_delete(pab)

  after := pab.change.after
  not after.ignore_public_acls

  msg := sprintf(
    "aws_s3_bucket_public_access_block.%s must set ignore_public_acls=true.",
    [pab.name],
  )
}

deny[msg] {
  pab := input.resource_changes[_]
  pab.type == "aws_s3_bucket_public_access_block"
  pab.mode == "managed"
  not is_delete(pab)

  after := pab.change.after
  not after.restrict_public_buckets

  msg := sprintf(
    "aws_s3_bucket_public_access_block.%s must set restrict_public_buckets=true.",
    [pab.name],
  )
}

bucket_has_public_access_block(bucket_name) {
  pab := input.resource_changes[_]
  pab.type == "aws_s3_bucket_public_access_block"
  pab.mode == "managed"
  not is_delete(pab)
  pab.name == bucket_name
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}