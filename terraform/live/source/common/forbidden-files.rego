package live.source.common.forbidden_files

# Purpose:
# Prevent live repositories from storing local variable files,
# secrets, plans, state files, or environment override files.
#
# This is source-code validation.
# It protects against unsafe Terraform repository patterns.
#
# Important:
# This policy depends on Conftest passing each .tf file as input.
# Filename checks are limited unless the pipeline passes file path metadata.
#
# For now, this policy checks Terraform source content patterns.
# Strong file-name validation can be added later by passing file paths into OPA.

forbidden_local_file_names := {
  "terraform.tfvars",
  "terraform.tfvars.json",
  "secrets.tfvars",
  "backend.tfvars",
  "override.tf",
  "override.tf.json",
}

forbidden_resource_types := {
  "local_file",
  "local_sensitive_file",
}

deny[msg] {
  resource := input.resource[_]

  resource_type := object.keys(resource)[_]
  forbidden_resource_types[resource_type]

  resource_instances := resource[resource_type]
  resource_name := object.keys(resource_instances)[_]

  msg := sprintf(
    "Forbidden local file resource '%s.%s' is not allowed in live repos.",
    [resource_type, resource_name],
  )
}