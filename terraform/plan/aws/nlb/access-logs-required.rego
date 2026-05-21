package aws.nlb.access_logs_required

# Purpose:
# Enforce Network Load Balancer access logging.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Network Load Balancers must enable access logs.
# - Access logs must define an S3 bucket.
# - NLB access logs support traffic analysis, incident response, and audit visibility.
#
# Note:
# S3 bucket encryption, lifecycle, access control, and log retention standards
# are enforced separately under aws.s3 and aws.cloudwatch policies.

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "network"

  access_logs := object.get(lb.change.after, "access_logs", [])

  count(access_logs) == 0

  msg := sprintf(
    "aws_lb.%s must enable access_logs for Network Load Balancer logging.",
    [lb.name],
  )
}

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "network"

  access_logs := object.get(lb.change.after, "access_logs", [])
  count(access_logs) > 0

  enabled := object.get(access_logs[0], "enabled", false)

  enabled != true

  msg := sprintf(
    "aws_lb.%s access_logs.enabled must be true for Network Load Balancers.",
    [lb.name],
  )
}

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "network"

  access_logs := object.get(lb.change.after, "access_logs", [])
  count(access_logs) > 0

  bucket := object.get(access_logs[0], "bucket", "")

  bucket == ""

  msg := sprintf(
    "aws_lb.%s access_logs must define bucket for Network Load Balancers.",
    [lb.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}