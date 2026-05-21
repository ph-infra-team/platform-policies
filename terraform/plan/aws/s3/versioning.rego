package aws.s3.versioning

# Purpose:
# Enforce S3 bucket versioning.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# All S3 buckets must enable versioning for recovery, auditability,
# ransomware protection, and accidental deletion protection.

deny[msg] {
  bucket := input.resource_changes[_]
  bucket.type == "aws_s3_bucket"
  bucket.mode == "managed"
  not is_delete(bucket)

  not bucket_has_versioning(bucket.name)

  msg := sprintf(
    "aws_s3_bucket.%s must have aws_s3_bucket_versioning enabled.",
    [bucket.name],
  )
}

deny[msg] {
  versioning := input.resource_changes[_]
  versioning.type == "aws_s3_bucket_versioning"
  versioning.mode == "managed"
  not is_delete(versioning)

  config := versioning.change.after.versioning_configuration[_]
  status := object.get(config, "status", "")

  status != "Enabled"

  msg := sprintf(
    "aws_s3_bucket_versioning.%s must set versioning_configuration.status=Enabled.",
    [versioning.name],
  )
}

bucket_has_versioning(bucket_name) {
  versioning := input.resource_changes[_]
  versioning.type == "aws_s3_bucket_versioning"
  versioning.mode == "managed"
  not is_delete(versioning)
  versioning.name == bucket_name
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}