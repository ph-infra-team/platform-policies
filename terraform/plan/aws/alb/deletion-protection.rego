package aws.alb.deletion_protection

# Purpose:
# Enforce deletion protection for Application Load Balancers.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Application Load Balancers must enable deletion protection.
# - This prevents accidental deletion of critical ingress infrastructure.
#
# Note:
# Environment-specific exceptions for non-production can be added later using tags.

deny[msg] {
  lb := input.resource_changes[_]
  lb.type == "aws_lb"
  lb.mode == "managed"
  not is_delete(lb)

  load_balancer_type := object.get(lb.change.after, "load_balancer_type", "")

  load_balancer_type == "application"

  enable_deletion_protection := object.get(lb.change.after, "enable_deletion_protection", false)

  enable_deletion_protection != true

  msg := sprintf(
    "aws_lb.%s must set enable_deletion_protection = true for Application Load Balancers.",
    [lb.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}