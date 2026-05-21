package live.source.common.deny_raw_resources

# Purpose:
# Live repositories must consume approved Terraform modules.
# They should not define raw infrastructure resources directly.
#
# This is a source-code policy.
# It validates Terraform source files before terraform plan.
#
# Allowed in live repos:
# - module blocks
# - provider blocks
# - terraform backend configuration
# - variables
# - locals
# - outputs
# - data sources
#
# Not allowed in live repos:
# - resource blocks such as aws_s3_bucket, aws_instance, aws_vpc
#
# Reason:
# Raw resources must live inside approved module repositories.
# Live repositories should only compose those modules for environments.

deny[msg] {
  resource := input.resource[_]

  resource_type := object.keys(resource)[_]
  resource_instances := resource[resource_type]

  resource_name := object.keys(resource_instances)[_]

  msg := sprintf(
    "Raw Terraform resource '%s.%s' is not allowed in live repos. Use approved Terraform modules instead.",
    [resource_type, resource_name],
  )
}