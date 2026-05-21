package aws.rds.deletion_protection

# Purpose:
# Enforce deletion protection for Amazon RDS database instances.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - RDS DB instances must enable deletion protection.
# - Accidental database deletion must be prevented by default.
#
# Note:
# Non-production exceptions can be added later using environment tags or approved exception metadata.

deny[msg] {
  db := input.resource_changes[_]
  db.type == "aws_db_instance"
  db.mode == "managed"
  not is_delete(db)

  deletion_protection := object.get(db.change.after, "deletion_protection", false)

  deletion_protection != true

  msg := sprintf(
    "aws_db_instance.%s must set deletion_protection = true.",
    [db.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}