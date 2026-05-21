package aws.common.deny_raw_resources

# This policy is intentionally disabled for now.
#
# Reason:
# Terraform plan JSON does not include repository path by default.
# Without repo metadata, this policy cannot reliably distinguish:
#
# - live repositories
# - module repositories
#
# Raw resource blocking is currently enforced at source-code level:
#
# terraform/live/source/common/deny-raw-resources.rego
#
# Future enhancement:
# Inject repo metadata into policy input, for example:
#
# {
#   "repo_path": "cloud_team/tf-live/aws/dev/app1",
#   "terraform_plan": { ... }
# }
#
# Then re-enable the deny rule below.

# deny[msg] {
#   repo_path := object.get(input, "repo_path", "")
#   contains(repo_path, "tf-live")
#
#   resource := input.resource_changes[_]
#   resource.mode == "managed"
#   startswith(resource.type, "aws_")
#   resource.change.actions[_] != "delete"
#
#   msg := sprintf(
#     "Raw AWS resource %s.%s is not allowed in tf-live repos. Use approved Terraform modules.",
#     [resource.type, resource.name],
#   )
# }