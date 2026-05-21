package aws.alb.https_only

# Purpose:
# Enforce HTTPS-only listener standards for ALB.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ALB listeners must not expose plain HTTP forwarding.
# - Listener port 443 must use HTTPS.
# - Listener port 80 is only allowed when redirecting to HTTPS.
#
# Note:
# This policy allows HTTP listener usage only for HTTP-to-HTTPS redirect patterns.

deny[msg] {
  listener := input.resource_changes[_]
  listener.type == "aws_lb_listener"
  listener.mode == "managed"
  not is_delete(listener)

  port := object.get(listener.change.after, "port", 0)
  protocol := object.get(listener.change.after, "protocol", "")

  port == 443
  protocol != "HTTPS"

  msg := sprintf(
    "aws_lb_listener.%s on port 443 must use HTTPS.",
    [listener.name],
  )
}

deny[msg] {
  listener := input.resource_changes[_]
  listener.type == "aws_lb_listener"
  listener.mode == "managed"
  not is_delete(listener)

  port := object.get(listener.change.after, "port", 0)
  protocol := object.get(listener.change.after, "protocol", "")

  port == 80
  protocol == "HTTP"

  not has_https_redirect(listener)

  msg := sprintf(
    "aws_lb_listener.%s on port 80 must redirect HTTP traffic to HTTPS.",
    [listener.name],
  )
}

deny[msg] {
  listener := input.resource_changes[_]
  listener.type == "aws_lb_listener"
  listener.mode == "managed"
  not is_delete(listener)

  protocol := object.get(listener.change.after, "protocol", "")

  protocol == "HTTP"

  port := object.get(listener.change.after, "port", 0)
  port != 80

  msg := sprintf(
    "aws_lb_listener.%s must not use HTTP except port 80 redirect to HTTPS.",
    [listener.name],
  )
}

has_https_redirect(listener) {
  default_action := object.get(listener.change.after, "default_action", [])
  count(default_action) > 0

  action_type := object.get(default_action[0], "type", "")
  action_type == "redirect"

  redirect := object.get(default_action[0], "redirect", [])
  count(redirect) > 0

  protocol := object.get(redirect[0], "protocol", "")
  port := object.get(redirect[0], "port", "")

  protocol == "HTTPS"
  port == "443"
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}