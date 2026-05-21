# Terraform Module Source Policies

## 1. Overview

The `terraform/modules/` directory contains governance policies for reusable Terraform module repositories.

These policies validate how Terraform modules are authored before they can be consumed by live infrastructure repositories.

Policies are written in **Rego** and executed using **Conftest** through the enterprise GitLab CI/CD platform.

---

## 2. Purpose

Reusable Terraform modules are the foundation of the enterprise infrastructure platform.

These policies ensure that all modules:

- follow enterprise Terraform standards
- remain reusable across environments
- avoid environment-specific configuration
- avoid backend ownership
- avoid provider ownership
- expose standardized interfaces
- support centralized governance

The goal is to create certified reusable infrastructure components that can safely be consumed by live repositories.

---

## 3. Enterprise Architecture Model

The platform follows a strict separation of responsibilities.

```text
Live repositories:
  Compose infrastructure
  Configure environments
  Own state and providers
  Consume approved modules

Module repositories:
  Define infrastructure implementation
  Encapsulate raw resources
  Expose reusable variables and outputs
  Remain environment-agnostic

This separation enables scalable enterprise platform engineering.

4. Why Module Governance Exists

Without module governance:

every team builds infrastructure differently
providers become inconsistent
state management becomes fragmented
modules become tightly coupled to environments
infrastructure patterns drift
security standards become inconsistent
upgrades become difficult

Module source governance prevents these problems early in the development lifecycle.

5. Folder Structure
terraform/modules/
├── README.md
└── source/
    ├── common/
    │   ├── no-provider-block.rego
    │   ├── no-backend-block.rego
    │   ├── required-examples.rego
    │   ├── required-outputs.rego
    │   ├── required-readme.rego
    │   └── required-variables.rego
    │
    └── aws/
        ├── allowed-resource-types.rego
        ├── no-hardcoded-account-ids.rego
        └── no-hardcoded-arns.rego

        
6. Source Policy Scope

These policies validate Terraform source code only.

They execute before:

terraform validate
terraform plan
terraform apply

They inspect Terraform .tf source files and repository structure.

They do not inspect generated infrastructure plans.

Infrastructure behavior validation belongs under:

terraform/plan/

7. Common Module Policies

Policies under:

terraform/modules/source/common/

apply to all Terraform modules regardless of cloud provider.

Examples:

Policy	Purpose
no-provider-block.rego	Prevents provider configuration inside reusable modules
no-backend-block.rego	Prevents backend configuration inside reusable modules
required-examples.rego	Requires module usage examples
required-variables.rego	Requires module input variables
required-outputs.rego	Requires module outputs
required-readme.rego	Requires module documentation

8. AWS-Specific Module Policies

Policies under:

terraform/modules/source/aws/

apply only to AWS Terraform modules.

Examples:

Policy	Purpose
allowed-resource-types.rego	Restricts unsupported resource providers
no-hardcoded-account-ids.rego	Prevents hardcoded AWS account IDs
no-hardcoded-arns.rego	Prevents hardcoded AWS ARNs

9. Why Modules Must Not Define Providers

Provider configuration belongs in live repositories.

Example:

provider "aws" {
  region = var.region
}

must exist only in the root/live repository.

Reason:

environments own credentials
environments own regions
environments own provider behavior
reusable modules must remain portable

10. Why Modules Must Not Define Backends

Terraform state ownership belongs in live repositories.

Modules must never manage state directly.

This prevents:

backend duplication
environment coupling
state conflicts
inconsistent state management

Enterprise state ownership belongs to the deployment layer.

11. Why Example Configurations Are Required

Every module must include:

examples/basic/

Reason:

validates module usability
supports pipeline testing
demonstrates correct usage
enables example-based Terraform planning
improves onboarding and documentation

The shared module pipeline validates modules using these example configurations.

12. Why Variables and Outputs Are Required

Reusable modules must expose stable interfaces.

Variables define:

module inputs

Outputs define:

module outputs

This creates predictable module contracts across teams and environments.

13. Why Hardcoded AWS Identifiers Are Forbidden

Hardcoded identifiers such as:

AWS account IDs
ARNs
region-specific values

reduce portability and create environment coupling.

Enterprise modules should instead use:

variables
data sources
module outputs
provider metadata

Example:

data "aws_caller_identity" "current" {}

instead of:

account_id = "123456789012"

14. Relationship to Live Policies

Module policies are different from live repository policies.

terraform/modules/source/

validates how reusable modules are authored.

terraform/live/source/

validates how environments consume those modules.

terraform/plan/

validates the infrastructure Terraform will actually create.

This layered model keeps governance maintainable and scalable.

15. Why There Is No Full AWS Service Tree Here

This folder intentionally does not contain:

s3/
ec2/
rds/
eks/
alb/
kms/

because source policies validate module authoring patterns, not infrastructure behavior.

Detailed infrastructure controls belong under:

terraform/plan/aws/

Examples:

Infrastructure Control	Correct Location
S3 must use KMS encryption	terraform/plan/aws/s3/
EC2 must enforce IMDSv2	terraform/plan/aws/ec2/
RDS must enable backups	terraform/plan/aws/rds/
EKS endpoint must be private	terraform/plan/aws/eks/

This separation avoids policy duplication and keeps governance scalable.

16. How These Policies Run

The shared Terraform module pipeline executes:

conftest test $TF_FILES \
  --policy platform-policies/terraform/modules/source \
  --all-namespaces

This occurs in the module governance stage before Terraform planning.

17. Pipeline Flow

High-level module validation flow:

Source Validation
        ↓
Terraform Validate
        ↓
Terraform Example Plan
        ↓
Plan Policy Validation
        ↓
Module Certification

18. Example Valid Module Pattern
resource "aws_s3_bucket" "this" {
  bucket = var.bucket_name
}

output "bucket_id" {
  value = aws_s3_bucket.this.id
}

This is valid because:

raw resources belong inside modules
provider configuration is absent
backend configuration is absent
variables and outputs are exposed

19. Example Invalid Module Pattern
provider "aws" {
  region = "us-east-1"
}

This is invalid because provider ownership belongs in live repositories.

20. Enterprise Benefits

These policies provide:

reusable infrastructure standards
consistent Terraform module design
stronger environment separation
improved portability
centralized governance
safer infrastructure reuse
scalable platform engineering

21. Future Expansion

Future module source policies may include:

required version pinning
forbidden local module paths
naming conventions
mandatory tagging interfaces
required telemetry outputs
approved provider versions
semantic version validation
documentation quality scoring

Cloud-specific policies may expand under:

terraform/modules/source/aws/
terraform/modules/source/azure/
terraform/modules/source/gcp/

22. Summary

The terraform/modules/ policy folder governs how reusable Terraform modules are authored.

It ensures modules:

remain reusable
avoid environment ownership
expose stable interfaces
follow enterprise standards
integrate safely into live infrastructure environments

This folder is a foundational component of the enterprise Terraform platform governance model.