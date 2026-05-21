package aws.guardduty.enabled

# Purpose:
# Enforce Amazon GuardDuty enablement.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - GuardDuty detector must be created.
# - GuardDuty detector must be enabled.
#
# Note:
# This policy validates GuardDuty enablement at the account level.
# Organization-wide delegated administrator and member account coverage
# can be added later under aws.governance policies.

deny[msg] {
  detector := input.resource_changes[_]
  detector.type == "aws_guardduty_detector"
  detector.mode == "managed"
  not is_delete(detector)

  enable := object.get(detector.change.after, "enable", false)

  enable != true

  msg := sprintf(
    "aws_guardduty_detector.%s must set enable = true.",
    [detector.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}