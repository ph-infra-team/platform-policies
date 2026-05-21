package aws.config.recorder_enabled

# Purpose:
# Enforce AWS Config recorder baseline.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - AWS Config configuration recorder must be created.
# - Recorder must have a valid IAM role ARN.
# - Recorder must record all supported resource types.
# - Recorder must include global resource types.
#
# Note:
# This policy validates AWS Config recorder configuration.
# IAM role least privilege is enforced separately under aws.iam policies.

deny[msg] {
  recorder := input.resource_changes[_]
  recorder.type == "aws_config_configuration_recorder"
  recorder.mode == "managed"
  not is_delete(recorder)

  role_arn := object.get(recorder.change.after, "role_arn", "")

  role_arn == ""

  msg := sprintf(
    "aws_config_configuration_recorder.%s must define role_arn.",
    [recorder.name],
  )
}

deny[msg] {
  recorder := input.resource_changes[_]
  recorder.type == "aws_config_configuration_recorder"
  recorder.mode == "managed"
  not is_delete(recorder)

  recording_group := object.get(recorder.change.after, "recording_group", [])

  count(recording_group) == 0

  msg := sprintf(
    "aws_config_configuration_recorder.%s must define recording_group.",
    [recorder.name],
  )
}

deny[msg] {
  recorder := input.resource_changes[_]
  recorder.type == "aws_config_configuration_recorder"
  recorder.mode == "managed"
  not is_delete(recorder)

  recording_group := object.get(recorder.change.after, "recording_group", [])
  count(recording_group) > 0

  all_supported := object.get(recording_group[0], "all_supported", false)

  all_supported != true

  msg := sprintf(
    "aws_config_configuration_recorder.%s must set recording_group.all_supported = true.",
    [recorder.name],
  )
}

deny[msg] {
  recorder := input.resource_changes[_]
  recorder.type == "aws_config_configuration_recorder"
  recorder.mode == "managed"
  not is_delete(recorder)

  recording_group := object.get(recorder.change.after, "recording_group", [])
  count(recording_group) > 0

  include_global_resource_types := object.get(recording_group[0], "include_global_resource_types", false)

  include_global_resource_types != true

  msg := sprintf(
    "aws_config_configuration_recorder.%s must set recording_group.include_global_resource_types = true.",
    [recorder.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}