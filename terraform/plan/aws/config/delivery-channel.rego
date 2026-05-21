package aws.config.delivery_channel

# Purpose:
# Enforce AWS Config delivery channel standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - AWS Config must deliver configuration history to an S3 bucket.
# - Delivery channel must define snapshot delivery frequency.
#
# Note:
# This policy validates AWS Config delivery channel presence and baseline settings.
# S3 bucket encryption, lifecycle, and access controls are enforced separately
# under aws.s3 policies.

deny[msg] {
  channel := input.resource_changes[_]
  channel.type == "aws_config_delivery_channel"
  channel.mode == "managed"
  not is_delete(channel)

  s3_bucket_name := object.get(channel.change.after, "s3_bucket_name", "")

  s3_bucket_name == ""

  msg := sprintf(
    "aws_config_delivery_channel.%s must define s3_bucket_name.",
    [channel.name],
  )
}

deny[msg] {
  channel := input.resource_changes[_]
  channel.type == "aws_config_delivery_channel"
  channel.mode == "managed"
  not is_delete(channel)

  snapshot_delivery_properties := object.get(channel.change.after, "snapshot_delivery_properties", [])

  count(snapshot_delivery_properties) == 0

  msg := sprintf(
    "aws_config_delivery_channel.%s must define snapshot_delivery_properties.",
    [channel.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}