package modules.source.common.required_outputs

# Purpose:
# Require Terraform modules to expose outputs.
#
# Scope:
# Terraform module repository source validation.
#
# Enterprise rules:
# - Module repositories must include outputs.tf.
# - outputs.tf must define at least one output block.
#
# Note:
# This is a repository-level policy and should be run against the module root.

deny[msg] {
  not input.output

  msg := "Terraform module must define outputs.tf with at least one output."
}