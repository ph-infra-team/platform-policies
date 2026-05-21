Terraform Live Repository Structure Policies
Purpose

This directory previously contained Rego policies that attempted to validate Terraform live repository structure.

Examples:

required Terraform backend configuration
required terraform { backend "http" {} }
repository-level layout validation
live repository structural governance

These policies were originally implemented using OPA/Rego and Conftest.

Why These Policies Were Removed From Active Rego Enforcement

During enterprise platform validation, an architectural limitation was identified with how Conftest evaluates Terraform HCL files.

The live source policy pipeline executes Conftest against Terraform .tf files individually:

conftest test $TF_FILES ...

This works correctly for:

Terraform semantic validation
Terraform resource validation
Terraform configuration analysis
module source governance
infrastructure policy evaluation

Examples:

approved module sources
no hardcoded ARNs
no hardcoded account IDs
deny raw resources
naming standards
tagging enforcement

However, repository structure validation is fundamentally different.

Problem With Repository Structure Validation In Rego

Repository structure validation requires repository-level awareness across multiple Terraform files.

Examples:

terraform {
  backend "http" {}
}

may exist only in:

versions.tf

while Conftest evaluates:

main.tf
provider.tf
outputs.tf
variables.tf

as separate inputs.

This caused:

false positives
repeated failures per file
inconsistent repository evaluation
cross-file visibility problems
brittle policy behavior

Examples of observed failures:

Live repo must define Terraform backend configuration.
Expected terraform { backend "http" {} }.

even when the backend configuration existed correctly inside the repository.

Enterprise Design Decision

Repository structure validation was intentionally moved from Rego into direct CI/CD pipeline enforcement.

This is the finalized enterprise approach.

Current Enforcement Model
Rego Responsibilities

OPA/Rego remains responsible for:

Terraform semantic validation
infrastructure governance
security controls
module source validation
policy-as-code enforcement

Examples:

allowed-module-sources.rego
no-hardcoded-arns.rego
no-hardcoded-account-ids.rego
deny-raw-resources.rego
required-tags.rego
approved-regions.rego

These policies validate Terraform semantics and infrastructure intent.

CI/CD Shell Responsibilities

Repository structure validation is now enforced directly inside GitLab CI/CD jobs using shell validation.

Examples:

grep -R 'backend "http"' . \
  --include="*.tf" \
  --exclude-dir=".terraform" \
  --exclude-dir="platform-policies" \
  --exclude-dir=".git"

If the required backend configuration is missing:

Pipeline FAILS

This provides:

deterministic validation
repository-wide visibility
filesystem-native checks
simpler operational behavior
easier debugging
faster execution
reduced policy complexity
Why This Is The Preferred Enterprise Model

Enterprise CI/CD platforms typically separate validation responsibilities by tool type.

Examples:

Validation Type	Recommended Tool
File existence	shell/bash
Directory structure	shell/bash
Backend existence	shell/bash
YAML syntax	yamllint
Terraform syntax	terraform validate
Terraform semantic governance	OPA/Rego
IaC security scanning	Checkov
Secret scanning	Gitleaks
Container scanning	Trivy/Grype

This separation keeps governance simpler, faster, and operationally stable.

Important Clarification

The removal of these policies from active Rego enforcement does NOT reduce governance enforcement.

The controls are still mandatory.

They are now enforced through:

GitLab CI/CD pipeline structure validation

instead of:

OPA/Rego semantic evaluation

The governance requirement remains unchanged.

Only the enforcement mechanism changed.

Current Enterprise Recommendation
Use Rego For
Terraform semantics
infrastructure governance
resource security
policy-as-code
compliance enforcement
module source restrictions
Use Shell/CI For
repository structure
backend existence
file existence
directory existence
cross-file repository validation

This is the finalized enterprise governance model for Terraform live repository structure validation.