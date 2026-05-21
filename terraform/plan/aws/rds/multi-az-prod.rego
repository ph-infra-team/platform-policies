package aws.rds.multi_az_prod

# Purpose:
# Enforce Multi-AZ standards for production RDS database instances.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Production RDS DB instances must enable multi_az.
# - Environment is determined from resource tags.
# - Non-production environments can use single-AZ unless stricter policy is added later.
#
# Note:
# This policy uses tags.Environment to identify production workloads.
# Accepted production values are prod and production.

production_values := {
  "prod",
  "production",
}

deny[msg] {
  db := input.resource_changes[_]
  db.type == "aws_db_instance"
  db.mode == "managed"
  not is_delete(db)

  tags := object.get(db.change.after, "tags", {})
  environment := lower(object.get(tags, "Environment", ""))

  production_values[environment]

  multi_az := object.get(db.change.after, "multi_az", false)

  multi_az != true

  msg := sprintf(
    "aws_db_instance.%s is tagged as production and must set multi_az = true.",
    [db.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}