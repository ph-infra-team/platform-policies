package aws.ecs.no_public_task

# Purpose:
# Prevent public IP assignment for ECS services.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ECS services must not assign public IPs.
# - ECS tasks must run in private subnets behind approved ingress patterns.
# - Public exposure should happen through ALB/API Gateway with WAF, not task ENIs.
#
# Note:
# This policy enforces private ECS networking for awsvpc mode services.
# Subnet classification can be added later using tags or network data context.

deny[msg] {
  service := input.resource_changes[_]
  service.type == "aws_ecs_service"
  service.mode == "managed"
  not is_delete(service)

  network_configuration := object.get(service.change.after, "network_configuration", [])
  count(network_configuration) > 0

  assign_public_ip := object.get(network_configuration[0], "assign_public_ip", false)

  assign_public_ip == true

  msg := sprintf(
    "aws_ecs_service.%s must not set network_configuration.assign_public_ip = true.",
    [service.name],
  )
}

deny[msg] {
  service := input.resource_changes[_]
  service.type == "aws_ecs_service"
  service.mode == "managed"
  not is_delete(service)

  network_configuration := object.get(service.change.after, "network_configuration", [])

  count(network_configuration) == 0

  msg := sprintf(
    "aws_ecs_service.%s must define network_configuration for private ECS networking.",
    [service.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}