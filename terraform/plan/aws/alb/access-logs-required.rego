package aws.alb.access_logs_required

# Purpose:
# Enforce ALB access logging.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Application Load Balancers must enable access logs.
# - Access logs must define an S3 bucket.
# - Access logs support audit, troubleshooting, threat detection, and compliance.
#
# Note:
# S3 bucket encryption, lifecycle, and bucket policy standards are enforced separately under aws.s3 policies.

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "application"

  access_logs := object.get(lb.change.after, "access_logs", [])

  count(access_logs) == 0

  msg := sprintf(
    "aws_lb.%s must enable access_logs for Application Load Balancer logging.",
    [lb.name],
  )
}

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "application"

  access_logs := object.get(lb.change.after, "access_logs", [])
  count(access_logs) > 0

  enabled := object.get(access_logs[0], "enabled", false)

  enabled != true

  msg := sprintf(
    "aws_lb.%s access_logs.enabled must be true.",
    [lb.name],
  )
}

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "application"

  access_logs := object.get(lb.change.after, "access_logs", [])
  count(access_logs) > 0

  bucket := object.get(access_logs[0], "bucket", "")

  bucket == ""

  msg := sprintf(
    "aws_lb.%s access_logs must define bucket.",
    [lb.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}