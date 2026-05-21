# Terraform Live Source Policies

## 1. Overview

The `terraform/live/` directory contains Terraform governance policies for **live infrastructure repositories**.

Live repositories are the repositories that deploy real infrastructure into cloud environments such as AWS development, staging, production, shared services, networking, security, and platform accounts.

These policies are written in **Rego** and executed using **Conftest** as part of the enterprise GitLab CI/CD pipeline.

---

## 2. Purpose

The purpose of this folder is to enforce source-code governance for live Terraform repositories before Terraform plan or apply is allowed to run.

Live repositories should not define unmanaged raw cloud resources directly.

Instead, they should consume approved reusable Terraform modules from centralized module repositories.

This folder helps enforce that model.

---

## 3. Enterprise Design Principle

Live repositories are meant to compose infrastructure.

Module repositories are meant to define infrastructure.

This means:

```text
Live repo:
  Uses approved modules
  Defines provider configuration
  Defines backend configuration
  Passes environment-specific variables
  Owns environment composition

Module repo:
  Defines raw resources
  Encapsulates implementation
  Exposes variables and outputs
  Enforces reusable standards

4. Why Live Source Policies Exist

Without source governance, live repositories could:

define raw AWS resources directly
bypass approved Terraform modules
use public or unapproved module sources
hardcode AWS account IDs
hardcode ARNs
store forbidden Terraform files
use local state
introduce inconsistent environment patterns

These risks can lead to:

security drift
compliance failures
duplicated infrastructure logic
inconsistent tagging
weak auditability
unsafe production changes


5. Folder Structure
terraform/live/
├── README.md
└── source/
    ├── common/
    │   ├── deny-raw-resources.rego
    │   ├── forbidden-files.rego
    │   └── required-backend.rego
    │
    └── aws/
        ├── allowed-aws-module-sources.rego
        ├── no-hardcoded-account-ids.rego
        └── no-hardcoded-arns.rego


6. Source Policy Scope

These policies validate Terraform source code only.

They run before:

terraform init
terraform validate
terraform plan
terraform apply

They inspect .tf source files and enforce architecture rules.

They do not inspect tfplan.json.

Plan-level infrastructure controls are handled separately under:

terraform/plan/

7. Common Policies

Policies under:

terraform/live/source/common/

apply to all live Terraform repositories, regardless of cloud provider.

Examples:

Policy	Purpose
deny-raw-resources.rego	Prevents raw Terraform resources in live repos
forbidden-files.rego	Prevents unsafe Terraform file patterns
required-backend.rego	Requires backend configuration for managed state

8. AWS-Specific Policies

Policies under:

terraform/live/source/aws/

apply only to AWS live Terraform repositories.

Examples:

Policy	Purpose
allowed-aws-module-sources.rego	Allows only approved internal AWS module sources
no-hardcoded-account-ids.rego	Prevents hardcoded AWS account IDs
no-hardcoded-arns.rego	Prevents hardcoded AWS ARNs

9. Why There Is No Full AWS Service Tree Here

This folder does not need a full AWS service structure such as:

s3/
ec2/
rds/
eks/
alb/
kms/
iam/

That structure belongs under:

terraform/plan/aws/

Reason:

terraform/live/source/aws/ validates how live repositories are written.

terraform/plan/aws/ validates what infrastructure Terraform will create.

For example:

Control	Correct Location
Live repo must use approved modules	terraform/live/source/aws/
Live repo must not hardcode AWS account IDs	terraform/live/source/aws/
S3 bucket must use KMS encryption	terraform/plan/aws/s3/
EC2 instance must use IMDSv2	terraform/plan/aws/ec2/
RDS must not be publicly accessible	terraform/plan/aws/rds/
EKS endpoint must be private	terraform/plan/aws/eks/

This separation prevents duplicate policies and keeps governance maintainable.

10. How These Policies Run

The shared live Terraform pipeline runs:

conftest test $TF_FILES \
  --policy platform-policies/terraform/live/source \
  --all-namespaces

This happens in the conftest-source-check job.

11. Pipeline Stage

These policies run in the governance stage:

governance

The high-level flow is:

security
  ↓
governance
  ↓
compliance
  ↓
lint
  ↓
fmt
  ↓
validate
  ↓
plan
  ↓
policy
  ↓
apply

12. Example Valid Live Repository Pattern
terraform {
  backend "http" {}
}

provider "aws" {
  region = var.aws_region
}

module "s3_bucket" {
  source = "git::ssh://git@gitlab.midhtech.local/cloud_team/tf-modules/aws/storage/tf-aws-s3-bucket.git?ref=v1.0.0"

  bucket_name = var.bucket_name
  environment = var.environment
  owner       = var.owner
}

This is allowed because:

it defines backend configuration
it defines provider configuration
it consumes an approved module
it does not define raw resources directly

13. Example Invalid Live Repository Pattern
resource "aws_s3_bucket" "this" {
  bucket = "my-bucket"
}

This is denied because live repositories must not define raw resources.

The resource must be implemented inside an approved module repository.

14. Enterprise Benefits

These policies provide:

module-only infrastructure governance
stronger separation of concerns
safer production deployments
reduced infrastructure drift
consistent environment composition
better auditability
reusable cloud platform standards

15. Relationship to Module Policies

Live source policies are different from module source policies.

terraform/live/source/

checks how live repos consume modules.

terraform/modules/source/

checks how reusable modules are authored.

terraform/plan/

checks the final infrastructure plan generated by either live repos or module examples.

16. Future Expansion

Future live source policies may include:

allowed provider aliases
environment naming rules
required root variables
required remote state data-source patterns
required module version pinning
forbidden local module paths
allowed Terraform workspace rules
multi-cloud source rules for Azure and GCP

Cloud-specific source policies should be added under:

terraform/live/source/aws/
terraform/live/source/azure/
terraform/live/source/gcp/

Common source policies should remain under:

terraform/live/source/common/

17. Summary

The terraform/live/ policy folder enforces how live Terraform repositories are allowed to be written.

It ensures live repositories:

use approved modules
do not define raw resources
do not hardcode cloud-specific identifiers
use managed Terraform state
follow enterprise platform standards

This folder is a key part of the enterprise Terraform governance model.