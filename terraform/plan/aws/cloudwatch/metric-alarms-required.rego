package aws.cloudwatch.metric_alarms_required

# Purpose:
# Enforce CloudWatch metric alarm baseline for critical AWS resources.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Critical infrastructure resources must have CloudWatch metric alarms.
# - EC2, RDS, ALB, and NAT Gateway resources are monitored by default.
# - At least one aws_cloudwatch_metric_alarm must exist in the same plan.
#
# Note:
# This is a baseline guardrail.
# Later versions can enforce resource-specific alarms such as CPU, status checks,
# database connections, latency, 5xx errors, and NAT packet drops.

monitored_resource_types := {
  "aws_instance",
  "aws_db_instance",
  "aws_lb",
  "aws_nat_gateway",
}

has_metric_alarm {
  alarm := input.resource_changes[_]
  alarm.type == "aws_cloudwatch_metric_alarm"
  alarm.mode == "managed"
  not is_delete(alarm)
}

deny[msg] {
  resource := input.resource_changes[_]
  monitored_resource_types[resource.type]
  resource.mode == "managed"
  not is_delete(resource)

  not has_metric_alarm

  msg := sprintf(
    "%s.%s requires at least one aws_cloudwatch_metric_alarm in the Terraform plan.",
    [resource.type, resource.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}