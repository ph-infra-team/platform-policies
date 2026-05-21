package modules.source.common.required_variables

# Purpose:
# Require Terraform modules to expose input variables.
#
# Scope:
# Terraform module repository source validation.
#
# Enterprise rules:
# - Module repositories must include variables.tf.
# - variables.tf must define at least one variable block.
#
# Note:
# This is a repository-level policy and should be run against the module root.

deny[msg] {
  not input.variable

  msg := "Terraform module must define variables.tf with at least one input variable."
}