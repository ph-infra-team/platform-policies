package aws.rds.backup_required

# Purpose:
# Enforce backup retention for Amazon RDS database instances.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - RDS DB instances must define backup_retention_period.
# - Backup retention must be at least 7 days.
# - Production databases should use longer retention through environment-specific policy later.
#
# Note:
# This baseline ensures point-in-time recovery is enabled.
# AWS Backup coverage is enforced separately under aws.backup policies.

minimum_backup_retention_days := 7

deny[msg] {
  db := input.resource_changes[_]
  db.type == "aws_db_instance"
  db.mode == "managed"
  not is_delete(db)

  backup_retention_period := object.get(db.change.after, "backup_retention_period", 0)

  backup_retention_period < minimum_backup_retention_days

  msg := sprintf(
    "aws_db_instance.%s must set backup_retention_period to at least %d days.",
    [db.name, minimum_backup_retention_days],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}