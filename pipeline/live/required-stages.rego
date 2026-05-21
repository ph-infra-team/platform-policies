package pipeline.required_stages

#
# IMPORTANT
#
# This policy is intentionally disabled for now.
#
# Reason:
# The enterprise pipeline architecture was updated so that:
#
#   terraform/live/aws.yml
#
# owns the stages centrally inside the shared pipeline wrapper.
#
# Consuming repositories now only require:
#
# include:
#   - project: infra_team/platform-pipelines
#     file: terraform/live/aws.yml
#
# Because stages are inherited from the shared template,
# they are NOT defined directly inside the consuming repo's
# .gitlab-ci.yml file.
#
# Conftest evaluates the local .gitlab-ci.yml source file,
# not GitLab merged YAML output.
#
# Therefore stage validation at the consuming repo layer
# would incorrectly fail even though the merged pipeline
# is valid.
#
# Future Enhancement:
#
# If we later lint merged GitLab YAML instead of raw source,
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
#   "apply",
#   "destroy",
#   "configure",
# ]
#
# deny[msg] {
#   not input.stages
#
#   msg := "Missing stages block. Required enterprise stages must be defined."
# }
#
# deny[msg] {
#   required := required_stages[_]
#
#   not stage_exists(required)
#
#   msg := sprintf("Missing required pipeline stage: %s", [required])
# }
#
# stage_exists(stage_name) {
#   input.stages[_] == stage_name
# }