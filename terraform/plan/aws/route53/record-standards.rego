package aws.route53.record_standards

# Purpose:
# Enforce Route 53 DNS record standards.
#
# Scope:
# Terraform plan JSON.
#
# Enterprise rules:
# - DNS records must define a valid record name.
# - DNS records must define a valid record type.
# - CNAME records must not be created at the zone apex.
# - Non-alias records must define ttl.
#
# Note:
# This policy validates baseline DNS hygiene.
# More advanced controls such as approved domains, public/private split-horizon,
# weighted/failover records, and protected records can be added later.

approved_record_types := {
  "A",
  "AAAA",
  "CAA",
  "CNAME",
  "MX",
  "NS",
  "PTR",
  "SOA",
  "SRV",
  "TXT",
}

deny[msg] {
  record := input.resource_changes[_]
  record.type == "aws_route53_record"
  record.mode == "managed"
  not is_delete(record)

  name := object.get(record.change.after, "name", "")

  name == ""

  msg := sprintf(
    "aws_route53_record.%s must define name.",
    [record.name],
  )
}

deny[msg] {
  record := input.resource_changes[_]
  record.type == "aws_route53_record"
  record.mode == "managed"
  not is_delete(record)

  record_type := object.get(record.change.after, "type", "")

  record_type == ""

  msg := sprintf(
    "aws_route53_record.%s must define type.",
    [record.name],
  )
}

deny[msg] {
  record := input.resource_changes[_]
  record.type == "aws_route53_record"
  record.mode == "managed"
  not is_delete(record)

  record_type := object.get(record.change.after, "type", "")

  record_type != ""
  not approved_record_types[record_type]

  msg := sprintf(
    "aws_route53_record.%s uses unsupported DNS record type '%s'. Approved types: %v.",
    [record.name, record_type, approved_record_types],
  )
}

deny[msg] {
  record := input.resource_changes[_]
  record.type == "aws_route53_record"
  record.mode == "managed"
  not is_delete(record)

  alias := object.get(record.change.after, "alias", [])
  count(alias) == 0

  ttl := object.get(record.change.after, "ttl", 0)

  ttl <= 0

  msg := sprintf(
    "aws_route53_record.%s must define ttl greater than 0 for non-alias records.",
    [record.name],
  )
}

deny[msg] {
  record := input.resource_changes[_]
  record.type == "aws_route53_record"
  record.mode == "managed"
  not is_delete(record)

  record_type := object.get(record.change.after, "type", "")
  name := object.get(record.change.after, "name", "")

  record_type == "CNAME"
  is_apex_record(name)

  msg := sprintf(
    "aws_route53_record.%s must not create CNAME records at the zone apex.",
    [record.name],
  )
}

is_apex_record(name) {
  parts := split(trim_suffix(name, "."), ".")
  count(parts) == 2
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}