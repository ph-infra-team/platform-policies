package aws.acm.no_expired_certificates

# Purpose:
# Prevent expired ACM certificates from being referenced.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - Imported ACM certificates must not be expired.
# - Certificates with explicit not_after values must be valid.
#
# Note:
# Terraform plan JSON may not always expose certificate expiration for AWS-managed certificates.
# This policy supports imported certificate validation when expiration metadata is available.

deny[msg] {
  cert := input.resource_changes[_]
  cert.type == "aws_acm_certificate"
  cert.mode == "managed"
  not is_delete(cert)

  not_after := object.get(cert.change.after, "not_after", "")

  not_after != ""
  time.parse_rfc3339_ns(not_after) <= time.now_ns()

  msg := sprintf(
    "aws_acm_certificate.%s is expired and must not be used.",
    [cert.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}