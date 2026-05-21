package aws.ecs.logging_required

# Purpose:
# Enforce logging standards for Amazon ECS task definitions.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ECS task definitions must define container_definitions.
# - Every container must configure logConfiguration.
# - The approved baseline log driver is awslogs.
# - awslogs must define log group, region, and stream prefix.
#
# Note:
# This policy parses ECS container_definitions JSON from Terraform plan output.
# CloudWatch log group encryption and retention are enforced separately under
# aws.cloudwatch policies.

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  container_definitions := object.get(task.change.after, "container_definitions", "")

  container_definitions == ""

  msg := sprintf(
    "aws_ecs_task_definition.%s must define container_definitions.",
    [task.name],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  container_definitions := object.get(task.change.after, "container_definitions", "")
  container_definitions != ""

  containers := json.unmarshal(container_definitions)
  container := containers[_]

  not object.get(container, "logConfiguration", false)

  msg := sprintf(
    "aws_ecs_task_definition.%s container '%s' must define logConfiguration.",
    [task.name, object.get(container, "name", "unknown")],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  container_definitions := object.get(task.change.after, "container_definitions", "")
  container_definitions != ""

  containers := json.unmarshal(container_definitions)
  container := containers[_]

  log_configuration := object.get(container, "logConfiguration", {})
  log_driver := object.get(log_configuration, "logDriver", "")

  log_driver != "awslogs"

  msg := sprintf(
    "aws_ecs_task_definition.%s container '%s' must use awslogs logDriver.",
    [task.name, object.get(container, "name", "unknown")],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  container_definitions := object.get(task.change.after, "container_definitions", "")
  container_definitions != ""

  containers := json.unmarshal(container_definitions)
  container := containers[_]

  log_configuration := object.get(container, "logConfiguration", {})
  options := object.get(log_configuration, "options", {})

  object.get(options, "awslogs-group", "") == ""

  msg := sprintf(
    "aws_ecs_task_definition.%s container '%s' must define awslogs-group.",
    [task.name, object.get(container, "name", "unknown")],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  container_definitions := object.get(task.change.after, "container_definitions", "")
  container_definitions != ""

  containers := json.unmarshal(container_definitions)
  container := containers[_]

  log_configuration := object.get(container, "logConfiguration", {})
  options := object.get(log_configuration, "options", {})

  object.get(options, "awslogs-region", "") == ""

  msg := sprintf(
    "aws_ecs_task_definition.%s container '%s' must define awslogs-region.",
    [task.name, object.get(container, "name", "unknown")],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  container_definitions := object.get(task.change.after, "container_definitions", "")
  container_definitions != ""

  containers := json.unmarshal(container_definitions)
  container := containers[_]

  log_configuration := object.get(container, "logConfiguration", {})
  options := object.get(log_configuration, "options", {})

  object.get(options, "awslogs-stream-prefix", "") == ""

  msg := sprintf(
    "aws_ecs_task_definition.%s container '%s' must define awslogs-stream-prefix.",
    [task.name, object.get(container, "name", "unknown")],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}