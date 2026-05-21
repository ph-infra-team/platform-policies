package aws.redshift.no_public_access

# Purpose:
# Prevent public exposure of Amazon Redshift clusters.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Redshift clusters must not be publicly accessible.
# - Redshift access must be restricted through private networking.
#
# Note:
# This policy validates the publicly_accessible flag.
# Security group ingress, subnet placement, and route controls are enforced
# separately under aws.network and aws.ec2 policies.

deny[msg] {
  cluster := input.resource_changes[_]
  cluster.type == "aws_redshift_cluster"
  cluster.mode == "managed"
  not is_delete(cluster)

  publicly_accessible := object.get(cluster.change.after, "publicly_accessible", false)

  publicly_accessible == true

  msg := sprintf(
    "aws_redshift_cluster.%s must set publicly_accessible = false.",
    [cluster.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}