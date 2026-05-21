package aws.ecs.task_execution_role

# Purpose:
# Enforce ECS task execution role standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ECS task definitions must define execution_role_arn.
# - Task definitions must define task_role_arn for application permissions.
# - Execution role and task role must not be the same role.
#
# Note:
# execution_role_arn is used by ECS agent for image pulls and log delivery.
# task_role_arn is used by the application container.
# IAM role least privilege is enforced separately under aws.iam policies.

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  execution_role_arn := object.get(task.change.after, "execution_role_arn", "")

  execution_role_arn == ""

  msg := sprintf(
    "aws_ecs_task_definition.%s must define execution_role_arn.",
    [task.name],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  task_role_arn := object.get(task.change.after, "task_role_arn", "")

  task_role_arn == ""

  msg := sprintf(
    "aws_ecs_task_definition.%s must define task_role_arn.",
    [task.name],
  )
}

deny[msg] {
  task := input.resource_changes[_]
  task.type == "aws_ecs_task_definition"
  task.mode == "managed"
  not is_delete(task)

  execution_role_arn := object.get(task.change.after, "execution_role_arn", "")
  task_role_arn := object.get(task.change.after, "task_role_arn", "")

  execution_role_arn != ""
  task_role_arn != ""
  execution_role_arn == task_role_arn

  msg := sprintf(
    "aws_ecs_task_definition.%s must use separate execution_role_arn and task_role_arn.",
    [task.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}