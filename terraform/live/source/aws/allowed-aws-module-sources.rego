package live.source.aws.allowed_aws_module_sources

# Purpose:
# Enforce approved Terraform module sources for AWS live repositories.
#
# Scope:
# Terraform live source validation.
#
# Enterprise rules:
# - Live repositories must consume certified Terraform modules.
# - Preferred source is the GitLab Terraform Module Registry.
# - Temporary HTTP Git source with immutable tag pinning is allowed until GitLab HTTPS is enabled.
# - Local paths, branches, unpinned Git sources, and unapproved registries are not allowed.
#
# Note:
# Registry source requires HTTPS discovery.
# Because the current self-hosted GitLab environment is HTTP-only, Git source with tag pinning
# is temporarily allowed as a transitional enterprise pattern.

approved_registry_source_prefixes := {
  "gitlab.midhtech.local/cloud_team/",
}

approved_git_source_prefixes := {
  "git::http://gitlab.midhtech.local/cloud_team/tf-modules/",
}

deny[msg] {
  modules := object.get(input, "module", {})
  module_name := object.keys(modules)[_]

  module_config := modules[module_name]
  source := object.get(module_config, "source", "")

  source == ""

  msg := sprintf(
    "Module '%s' is missing required source attribute.",
    [module_name],
  )
}

deny[msg] {
  modules := object.get(input, "module", {})
  module_name := object.keys(modules)[_]

  module_config := modules[module_name]
  source := object.get(module_config, "source", "")

  source != ""
  not approved_module_source(source)

  msg := sprintf(
    "Module '%s' uses unapproved source '%s'. Use approved GitLab Registry source or temporary approved Git source with immutable tag pinning.",
    [module_name, source],
  )
}

deny[msg] {
  modules := object.get(input, "module", {})
  module_name := object.keys(modules)[_]

  module_config := modules[module_name]
  source := object.get(module_config, "source", "")

  is_approved_git_source(source)
  not has_version_tag_ref(source)

  msg := sprintf(
    "Module '%s' uses Git source '%s' without immutable semantic version tag ref. Use ?ref=vX.Y.Z.",
    [module_name, source],
  )
}

approved_module_source(source) {
  is_approved_registry_source(source)
}

approved_module_source(source) {
  is_approved_git_source(source)
}

is_approved_registry_source(source) {
  prefix := approved_registry_source_prefixes[_]
  startswith(source, prefix)
}

is_approved_git_source(source) {
  prefix := approved_git_source_prefixes[_]
  startswith(source, prefix)
}

has_version_tag_ref(source) {
  regex.match(`\?ref=v[0-9]+\.[0-9]+\.[0-9]+$`, source)
}