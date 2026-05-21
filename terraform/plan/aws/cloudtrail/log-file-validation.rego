package aws.cloudtrail.log_file_validation

# Purpose:
# Enforce CloudTrail log file integrity validation.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - CloudTrail must enable log file validation.
# - Trails without enable_log_file_validation are denied.
#
# Note:
# Log file validation helps detect unauthorized modification,
# deletion, or tampering of CloudTrail log files.

deny[msg] {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)

  enable_log_file_validation := object.get(trail.change.after, "enable_log_file_validation", false)

  enable_log_file_validation != true

  msg := sprintf(
    "aws_cloudtrail.%s must set enable_log_file_validation = true.",
    [trail.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}