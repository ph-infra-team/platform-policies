package aws.rds.encryption

# Purpose:
# Enforce encryption at rest for Amazon RDS database instances.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - RDS DB instances must enable storage encryption.
# - RDS DB instances must use a customer-managed KMS key.
#
# Note:
# This policy validates database encryption configuration.
# KMS key rotation and key policy requirements are enforced separately
# under aws.kms policies.

deny[msg] {
  db := input.resource_changes[_]
  db.type == "aws_db_instance"
  db.mode == "managed"
  not is_delete(db)

  storage_encrypted := object.get(db.change.after, "storage_encrypted", false)

  storage_encrypted != true

  msg := sprintf(
    "aws_db_instance.%s must set storage_encrypted = true.",
    [db.name],
  )
}

deny[msg] {
  db := input.resource_changes[_]
  db.type == "aws_db_instance"
  db.mode == "managed"
  not is_delete(db)

  storage_encrypted := object.get(db.change.after, "storage_encrypted", false)
  kms_key_id := object.get(db.change.after, "kms_key_id", "")

  storage_encrypted == true
  kms_key_id == ""

  msg := sprintf(
    "aws_db_instance.%s must define kms_key_id using a customer-managed KMS key.",
    [db.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}