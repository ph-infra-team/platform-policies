package aws.rds.no_public_access

# Purpose:
# Prevent public exposure of Amazon RDS database instances.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - RDS DB instances must not be publicly accessible.
# - Database access must be restricted through private networking.
#
# Note:
# This policy validates the publicly_accessible flag.
# Security group ingress and subnet classification are enforced separately
# under aws.network and aws.ec2 policies.

deny[msg] {
  db := input.resource_changes[_]
  db.type == "aws_db_instance"
  db.mode == "managed"
  not is_delete(db)

  publicly_accessible := object.get(db.change.after, "publicly_accessible", false)

  publicly_accessible == true

  msg := sprintf(
    "aws_db_instance.%s must set publicly_accessible = false.",
    [db.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}