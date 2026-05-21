package aws.iam.role_boundaries

# Purpose:
# Require IAM permissions boundaries for IAM roles.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rule:
# IAM roles should use approved permissions boundaries to limit maximum
# permissions and reduce privilege-escalation risk.
#
# Current baseline:
# - Every aws_iam_role must define permissions_boundary.
#
# Future enhancement:
# - Validate boundary ARN against approved enterprise boundary ARNs.

deny[msg] {
  role := input.resource_changes[_]
  role.type == "aws_iam_role"
  role.mode == "managed"
  not is_delete(role)

  boundary := object.get(role.change.after, "permissions_boundary", "")

  boundary == ""

  msg := sprintf(
    "aws_iam_role.%s must define permissions_boundary using an approved enterprise IAM boundary.",
    [role.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}