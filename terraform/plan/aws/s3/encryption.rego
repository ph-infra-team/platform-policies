package aws.s3.encryption

# Purpose:
# Enforce server-side encryption for all S3 buckets.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Every S3 bucket must use aws_s3_bucket_server_side_encryption_configuration.
# - S3 default encryption must use aws:kms.
# - kms_master_key_id must be explicitly configured.
#
# Note:
# When the KMS key is created in the same Terraform plan, Terraform may mark
# kms_master_key_id as "known after apply" under change.after_unknown.
# That is valid enterprise behavior, so this policy accepts either:
# - a concrete kms_master_key_id value in change.after
# - an unknown kms_master_key_id tracked in change.after_unknown

deny[msg] {
  bucket := input.resource_changes[_]
  bucket.type == "aws_s3_bucket"
  bucket.mode == "managed"
  not is_delete(bucket)

  not bucket_has_encryption(bucket.name)

  msg := sprintf(
    "aws_s3_bucket.%s must have aws_s3_bucket_server_side_encryption_configuration.",
    [bucket.name],
  )
}

deny[msg] {
  enc := input.resource_changes[_]
  enc.type == "aws_s3_bucket_server_side_encryption_configuration"
  enc.mode == "managed"
  not is_delete(enc)

  not uses_kms_algorithm(enc)

  msg := sprintf(
    "aws_s3_bucket_server_side_encryption_configuration.%s must use aws:kms encryption.",
    [enc.name],
  )
}

deny[msg] {
  enc := input.resource_changes[_]
  enc.type == "aws_s3_bucket_server_side_encryption_configuration"
  enc.mode == "managed"
  not is_delete(enc)

  uses_kms_algorithm(enc)
  not kms_key_id_defined_or_unknown(enc)

  msg := sprintf(
    "aws_s3_bucket_server_side_encryption_configuration.%s must specify kms_master_key_id when using aws:kms.",
    [enc.name],
  )
}

bucket_has_encryption(bucket_name) {
  enc := input.resource_changes[_]
  enc.type == "aws_s3_bucket_server_side_encryption_configuration"
  enc.mode == "managed"
  not is_delete(enc)
  enc.name == bucket_name
}

uses_kms_algorithm(enc) {
  rule := object.get(enc.change.after, "rule", [])[_]
  default_enc := object.get(rule, "apply_server_side_encryption_by_default", [])[_]
  algo := object.get(default_enc, "sse_algorithm", "")

  algo == "aws:kms"
}

kms_key_id_defined_or_unknown(enc) {
  rule := object.get(enc.change.after, "rule", [])[_]
  default_enc := object.get(rule, "apply_server_side_encryption_by_default", [])[_]

  kms_key_id := object.get(default_enc, "kms_master_key_id", "")
  kms_key_id != ""
}

kms_key_id_defined_or_unknown(enc) {
  rule_unknown := object.get(enc.change.after_unknown, "rule", [])[_]
  default_enc_unknown := object.get(rule_unknown, "apply_server_side_encryption_by_default", [])[_]

  object.get(default_enc_unknown, "kms_master_key_id", false) == true
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}