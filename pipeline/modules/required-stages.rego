package pipeline.required_stages

#
# IMPORTANT
#
# This policy is intentionally disabled for now.
#
# Reason:
# The enterprise module pipeline architecture was updated so that:
#
#   terraform/modules/aws.yml
#
# owns the stages centrally inside the shared pipeline wrapper.
#
# Consuming module repositories now only require:
#
# include:
#   - project: infra_team/platform-pipelines
#     file: terraform/modules/aws.yml
#
# Since stages are inherited from the shared template,
# they are NOT present directly in the module repo's
# .gitlab-ci.yml source file.
#
# Conftest validates raw source YAML,
# not GitLab merged pipeline YAML.
#
# Enforcing stages here would therefore generate false failures.
#
# Future Enhancement:
#
# If merged GitLab YAML validation is implemented later,
# this policy can be re-enabled.
#
# Example required stages:
#
# required_stages := [
#   "security",
#   "governance",
#   "compliance",
#   "lint",
#   "fmt",
#   "validate",
#   "plan",
#   "policy",
#   "release",
# ]
#
# deny[msg] {
#   not input.stages
#
#   msg := "Missing stages block. Required enterprise module stages must be defined."
# }
#
# deny[msg] {
#   required := required_stages[_]
#
#   not stage_exists(required)
#
#   msg := sprintf("Missing required module pipeline stage: %s", [required])
# }
#
# stage_exists(stage_name) {
#   input.stages[_] == stage_name
# }