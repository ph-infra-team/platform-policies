package modules.source.common.required_readme

# NOTE:
# Conftest is currently testing only Terraform .tf files.
# README.md file existence cannot be reliably checked from Terraform HCL input alone.
#
# This policy is intentionally non-blocking until the pipeline passes repository
# file metadata or runs a separate shell validation for README.md.
#
# Recommended enterprise implementation:
# Validate README.md existence in the module pipeline before Conftest.

default readme_policy_enabled := false

deny[msg] {
  readme_policy_enabled
  not input.__files__["README.md"]

  msg := "Terraform module repository must include README.md."
}