package aws.common.approved_regions

# Purpose:
# Restrict Terraform-managed AWS resources to approved enterprise regions.
#
# Scope:
# Terraform plan JSON.
#
# Approved regions should align with:
# - compliance boundaries
# - data residency
# - platform support model
# - network/security operations coverage

approved_regions := {
  "us-east-1",
  "us-east-2",
  "us-west-2",
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.mode == "managed"
  not is_delete(resource)

  region := resource_region(resource)
  region != ""
  not approved_regions[region]

  msg := sprintf(
    "%s.%s is planned in unapproved AWS region '%s'. Approved regions: us-east-1, us-east-2, us-west-2.",
    [resource.type, resource.name, region],
  )
}

resource_region(resource) = region {
  region := object.get(resource.change.after, "region", "")
  region != ""
}

resource_region(resource) = region {
  explicit_region := object.get(resource.change.after, "region", "")
  explicit_region == ""

  az := object.get(resource.change.after, "availability_zone", "")
  regex.match("^[a-z]{2}-[a-z]+-[0-9][a-z]$", az)
  region := substring(az, 0, count(az) - 1)
}

resource_region(resource) = "" {
  explicit_region := object.get(resource.change.after, "region", "")
  explicit_region == ""

  az := object.get(resource.change.after, "availability_zone", "")
  not regex.match("^[a-z]{2}-[a-z]+-[0-9][a-z]$", az)
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
