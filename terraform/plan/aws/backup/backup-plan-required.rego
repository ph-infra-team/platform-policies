package aws.backup.backup_plan_required

# Purpose:
# Enforce AWS Backup plan coverage for backup-eligible resources.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Backup-eligible resources require an AWS Backup plan.
# - A backup selection must be present to associate resources with the plan.
# - RDS, EFS, DynamoDB, and EBS volumes are treated as backup-eligible.
#
# Note:
# This baseline validates backup governance presence.
# Later versions can enforce resource-specific backup frequency, retention,
# lifecycle transitions, and production-only stricter controls.

backup_eligible_resource_types := {
  "aws_db_instance",
  "aws_efs_file_system",
  "aws_dynamodb_table",
  "aws_ebs_volume",
}

backup_eligible_resource_exists {
  resource := input.resource_changes[_]
  backup_eligible_resource_types[resource.type]
  resource.mode == "managed"
  not is_delete(resource)
}

backup_plan_exists {
  plan := input.resource_changes[_]
  plan.type == "aws_backup_plan"
  plan.mode == "managed"
  not is_delete(plan)
}

backup_selection_exists {
  selection := input.resource_changes[_]
  selection.type == "aws_backup_selection"
  selection.mode == "managed"
  not is_delete(selection)
}

deny[msg] {
  backup_eligible_resource_exists
  not backup_plan_exists

  msg := "Backup-eligible resources require aws_backup_plan in the Terraform plan."
}

deny[msg] {
  backup_eligible_resource_exists
  not backup_selection_exists

  msg := "Backup-eligible resources require aws_backup_selection to associate resources with an AWS Backup plan."
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}