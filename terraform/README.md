# Terraform Governance Policies

# Purpose

This directory contains enterprise Terraform governance policies for the platform-policies repository.

The Terraform policy layer enforces how Terraform is written, structured, planned, and deployed across the enterprise platform.

It supports:

- module-only infrastructure
- source-code governance
- Terraform plan governance
- reusable module standards
- live repository standards
- AWS infrastructure controls
- centralized policy-as-code
- GitLab CI/CD enforcement
- enterprise security and compliance

---

# Directory Structure

```text
terraform/
├── live/
├── modules/
└── plan/
```

---

# 1. `terraform/live/`

This directory contains policies for **Terraform live repositories**.

Live repositories are environment-specific execution repositories.

Examples:

```text
tf-live-aws-dev-ec2
tf-live-aws-prod-s3
tf-live-aws-dev-network
```

Live repos are responsible for:

- calling approved Terraform modules
- configuring backend/state
- passing environment inputs
- producing Terraform plans
- applying infrastructure changes

Live repos should not define raw infrastructure resources directly unless specifically approved.

---

# 2. `terraform/modules/`

This directory contains policies for **Terraform module repositories**.

Module repositories are reusable building blocks.

Examples:

```text
tf-aws-s3-bucket
tf-aws-ec2
tf-aws-rds
tf-aws-eks
```

Module repos are responsible for:

- defining reusable infrastructure logic
- exposing variables
- exposing outputs
- providing examples
- documenting usage
- avoiding backend blocks
- avoiding provider ownership

Modules should be reusable across accounts, regions, and environments.

---

# 3. `terraform/plan/`

This directory contains policies for **Terraform plan validation**.

Plan policies validate generated Terraform plans:

```bash
terraform show -json tfplan.binary > tfplan.json
```

Plan policies enforce actual infrastructure behavior such as:

- encryption
- tagging
- IAM restrictions
- no public exposure
- private networking
- logging
- backup
- WAF
- EKS standards
- database standards
- governance controls

---

# Enterprise Policy Layers

The Terraform governance model uses multiple layers.

```text
Terraform Source Code
   ↓
Source Policies
   ↓
Terraform Plan
   ↓
Plan Policies
   ↓
Approved Infrastructure
```

---

# Source Policies vs Plan Policies

# Source Policies

Source policies validate the Terraform code itself.

Examples:

- no raw resources in live repos
- required backend block
- approved module sources
- no provider block in modules
- no backend block in modules
- required README
- required variables
- required outputs
- required examples

Source policies protect the platform structure before Terraform creates a plan.

---

# Plan Policies

Plan policies validate the infrastructure Terraform intends to create.

Examples:

- S3 must use KMS encryption
- EC2 must not have public IPs
- EBS must be encrypted
- RDS must not be public
- EKS endpoint must be private
- CloudTrail must be enabled
- IAM wildcards must be denied
- WAF must protect public endpoints

Plan policies protect the actual runtime infrastructure.

---

# Enterprise Terraform Standards

# Module-Only Model

Live repositories must consume approved modules.

Correct:

```hcl
module "s3_bucket" {
  source = "git::ssh://gitlab.midhtech.local/cloud_team/tf-modules/aws/storage/tf-aws-s3-bucket.git"
}
```

Not allowed:

```hcl
resource "aws_s3_bucket" "example" {
  bucket = "example"
}
```

Raw resources in live repositories are restricted by source policies.

---

# Separation of Responsibilities

# Platform Pipelines

Owned by platform engineering.

Responsible for:

- shared GitLab CI/CD templates
- Terraform workflow
- security scans
- OPA policy execution
- apply/destroy controls
- AWX integration hooks

---

# Platform Policies

Owned by platform/security engineering.

Responsible for:

- Rego policies
- source validation
- plan validation
- compliance guardrails
- enterprise standards

---

# Terraform Modules

Owned by platform/cloud engineering.

Responsible for:

- reusable infrastructure modules
- approved patterns
- secure defaults
- documentation
- examples
- outputs

---

# Live Repositories

Owned by application/platform teams.

Responsible for:

- consuming approved modules
- environment-specific configuration
- deployment through shared pipelines
- no local bypass of enterprise controls

---

# Recommended Enterprise Flow

```text
Developer commits Terraform code
   ↓
GitLab shared pipeline runs
   ↓
Source policy validation
   ↓
terraform fmt
   ↓
terraform validate
   ↓
terraform plan
   ↓
tfplan.json generated
   ↓
Plan policy validation
   ↓
Checkov / TFLint / security scans
   ↓
Manual approval for apply
   ↓
Terraform apply
   ↓
Optional AWX configuration
```

---

# CI/CD Usage

Terraform repositories should consume shared pipelines from:

```yaml
include:
  - project: infra_team/platform-pipelines
    file: terraform/live/aws.yml
```

Module repositories should consume module pipelines from:

```yaml
include:
  - project: infra_team/platform-pipelines
    file: terraform/modules/aws.yml
```

---

# Running Source Policies

Example:

```bash
conftest test . \
  --policy terraform/live/source \
  --all-namespaces
```

For modules:

```bash
conftest test . \
  --policy terraform/modules/source \
  --all-namespaces
```

---

# Running Plan Policies

Generate plan JSON:

```bash
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
```

Run policies:

```bash
conftest test tfplan.json \
  --policy terraform/plan/aws \
  --all-namespaces
```

---

# Formatting and Validation

Format Rego:

```bash
opa fmt -w terraform
```

Validate Rego syntax:

```bash
opa check terraform
```

---

# Enterprise Backend Standard

Live repositories must use a remote backend.

In this platform, GitLab HTTP backend is used for Terraform state.

Example backend:

```hcl
terraform {
  backend "http" {}
}
```

Backend details are injected through CI variables:

```text
TF_HTTP_ADDRESS
TF_HTTP_LOCK_ADDRESS
TF_HTTP_UNLOCK_ADDRESS
TF_HTTP_USERNAME
TF_HTTP_PASSWORD
TF_HTTP_LOCK_METHOD
TF_HTTP_UNLOCK_METHOD
```

This keeps state centralized, locked, auditable, and pipeline-managed.

---

# Module Repository Standards

Terraform modules must not contain:

```hcl
terraform {
  backend "..."
}
```

Modules must not own provider configuration.

Modules should include:

```text
README.md
variables.tf
outputs.tf
examples/
```

Modules should expose reusable inputs and outputs while avoiding environment-specific assumptions.

---

# AWS Plan Policy Domains

Current AWS plan policy domains include:

```text
common
ec2
s3
kms
iam
network
cloudwatch
cloudtrail
config
guardduty
securityhub
acm
alb
api-gateway
backup
ecr
ecs
efs
eks
elasticache
lambda
nlb
opensearch
rds
redshift
route53
secretsmanager
sns
sqs
waf
governance
```

---

# Governance Philosophy

These policies are designed for enterprise environments, not small labs.

They enforce:

- secure defaults
- private networking
- encryption everywhere
- least privilege
- no unmanaged public exposure
- centralized logging
- backup and recovery
- consistent tagging
- account governance
- pipeline-controlled deployment

---

# Important Design Decision

Networking foundation resources should be owned by dedicated network/foundation repositories.

Examples:

```text
VPC
subnets
route tables
NAT gateways
VPC endpoints
IPAM
```

Workload repositories should consume these through:

```hcl
data "aws_vpc" "selected" {}
data "aws_subnet" "private" {}
```

or:

```hcl
data "terraform_remote_state" "network" {}
```

This prevents duplicate networking, inconsistent endpoint creation, and environment drift.

---

# Operational Model

Terraform is responsible for:

- provisioning infrastructure
- managing cloud resources
- producing outputs
- enforcing desired state

AWX/Ansible is responsible for:

- day-2 server configuration
- agent installation
- patching
- application bootstrap
- operational automation

This separation keeps Terraform focused on infrastructure state and AWX focused on configuration management.

---

# Future Expansion

Planned future areas:

- Azure policy structure
- GCP policy structure
- EKS add-on governance
- Helm policy validation
- ArgoCD governance
- Kubernetes admission policies
- drift detection
- cost governance
- FinOps policy controls
- multi-account landing zone validation
- AWS Organizations delegated admin controls

---

# Final Principle

Terraform governance in this repository exists to make infrastructure:

- repeatable
- secure
- auditable
- compliant
- reusable
- scalable
- enterprise-ready

Every Terraform repository should follow the platform model:

```text
Shared Pipelines
   ↓
Source Policies
   ↓
Terraform Plan
   ↓
Plan Policies
   ↓
Controlled Apply
   ↓
Operational Automation
```