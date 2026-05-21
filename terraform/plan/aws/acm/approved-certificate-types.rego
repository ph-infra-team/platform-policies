package aws.acm.approved_certificate_types

# Purpose:
# Enforce approved ACM certificate creation standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - ACM certificates must use DNS validation.
# - Email validation is not allowed.
# - Private certificate authority usage must be explicitly governed later.
#
# Note:
# DNS validation supports automation, renewal safety, and enterprise certificate lifecycle management.

deny[msg] {
  cert := input.resource_changes[_]
  cert.type == "aws_acm_certificate"
  cert.mode == "managed"
  not is_delete(cert)

  validation_method := object.get(cert.change.after, "validation_method", "")

  validation_method != "DNS"

  msg := sprintf(
    "aws_acm_certificate.%s must use DNS validation. EMAIL validation is not allowed.",
    [cert.name],
  )
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}