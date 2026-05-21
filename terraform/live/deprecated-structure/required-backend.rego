package live.source.common.required_backend

# Purpose:
# Live repositories must define Terraform backend configuration.
#
# This is source-code validation.
# It checks that a terraform backend block exists in the live repository.
#
# Enterprise standard:
# Live repositories use centrally managed Terraform state.
#
# Current implementation:
# The shared pipeline uses GitLab HTTP backend variables:
# - TF_HTTP_ADDRESS
# - TF_HTTP_LOCK_ADDRESS
# - TF_HTTP_UNLOCK_ADDRESS
#
# Therefore the live repo should contain:
#
# terraform {
#   backend "http" {}
# }
#
# This ensures live repositories are not using local state.

deny[msg] {
  not has_terraform_backend

  msg := "Live repo must define Terraform backend configuration. Expected terraform { backend \"http\" {} }."
}

has_terraform_backend {
  terraform_block := input.terraform[_]
  terraform_block.backend
}