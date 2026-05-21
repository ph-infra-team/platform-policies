package aws.cloudtrail.multi_region_enabled

# Purpose:
# Enforce multi-region CloudTrail logging.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - CloudTrail must be configured as multi-region.
# - Single-region trails are not allowed for enterprise account logging.
#
# Note:
# This policy applies to account-level CloudTrail resources.
# Organization trails and delegated administrator patterns can be added later.

deny[msg] {
  trail := input.resource_changes[_]
  trail.type == "aws_cloudtrail"
  trail.mode == "managed"
  not is_delete(trail)

  is_multi_region_trail := object.get(trail.change.after, "is_multi_region_trail", false)

  is_multi_region_trail != true

  msg := sprintf(
    "aws_cloudtrail.%s must set is_multi_region_trail = true.",
    [trail.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}