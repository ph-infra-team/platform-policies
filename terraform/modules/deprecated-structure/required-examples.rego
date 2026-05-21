package modules.source.common.required_examples

# Purpose:
# Require Terraform modules to include a basic example.
#
# Scope:
# Terraform module source validation.
#
# Enterprise rules:
# - Module repositories must include examples/basic.
# - The basic example must call the module using source = "../../".
#
# Note:
# This validates that the module has a consumer-style example for CI plan testing.

deny[msg] {
  not module_example_exists

  msg := "Terraform module repository must include examples/basic with module source = \"../../\"."
}

module_example_exists {
  module_blocks := object.get(input, "module", {})
  module_name := object.keys(module_blocks)[_]

  module_config := module_blocks[module_name]
  source := object.get(module_config, "source", "")

  source == "../../"
}