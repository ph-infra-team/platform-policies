# Platform Policies

# Purpose

`platform-policies` is the centralized enterprise policy-as-code repository for the platform engineering ecosystem.

This repository contains Open Policy Agent (OPA) Rego policies that enforce:

- infrastructure governance
- Terraform standards
- GitLab CI/CD standards
- cloud security controls
- compliance baselines
- enterprise architecture rules
- platform engineering guardrails
- operational governance

The goal is to provide centralized, reusable, auditable governance across all infrastructure and deployment repositories.

---

# Enterprise Vision

This repository is part of a larger enterprise platform engineering architecture.

Target architecture:

```text
Developer
   ↓
GitLab
   ↓
Shared Pipelines
   ↓
OPA/Rego Governance
   ↓
Terraform Modules
   ↓
AWS Infrastructure
   ↓
AWX Configuration
   ↓
EKS Platform
   ↓
Helm
   ↓
ArgoCD
   ↓
Applications
```

This repository is the governance layer inside that architecture.

---

# What This Repository Governs

The policies in this repository govern:

- Terraform source code
- Terraform execution plans
- GitLab pipelines
- infrastructure security
- IAM controls
- networking controls
- tagging standards
- account governance
- Kubernetes platform standards
- platform operational controls

---

# Repository Structure

```text
platform-policies/
├── pipeline/
├── terraform/
├── docs/
├── tests/
├── README.md
└── VERSION
```

---

# Core Policy Domains

# 1. Pipeline Policies

Location:

```text
pipeline/
```

Purpose:

Govern GitLab CI/CD pipelines.

Examples:

- required shared pipeline includes
- required stages
- required jobs
- prevent local apply jobs
- prevent bypassing enterprise templates

These policies ensure all repositories use centralized platform pipelines.

---

# 2. Terraform Policies

Location:

```text
terraform/
```

Purpose:

Govern Terraform infrastructure lifecycle.

Subdomains:

```text
terraform/live/
terraform/modules/
terraform/plan/
```

---

# Terraform Governance Layers

# A. Live Source Policies

Location:

```text
terraform/live/source/
```

Purpose:

Validate Terraform live repository source code.

Examples:

- module-only infrastructure
- deny raw resources
- required backend
- approved module sources
- forbidden files

---

# B. Module Source Policies

Location:

```text
terraform/modules/source/
```

Purpose:

Validate reusable Terraform modules.

Examples:

- no backend blocks
- no provider ownership
- required README
- required variables
- required outputs
- required examples

---

# C. Terraform Plan Policies

Location:

```text
terraform/plan/
```

Purpose:

Validate generated Terraform plans (`tfplan.json`).

Examples:

- encryption enforcement
- no public exposure
- IAM restrictions
- EKS governance
- database standards
- logging requirements
- WAF enforcement
- governance services

---

# Enterprise Policy Philosophy

The platform intentionally separates:

# Source Validation

Validates:

- how Terraform is written
- repository structure
- module usage
- platform standards

This happens before Terraform planning.

---

# Runtime Infrastructure Validation

Validates:

- actual infrastructure behavior
- security posture
- encryption
- networking
- compliance
- operational standards

This happens after Terraform plan generation.

---

# Enterprise Design Principles

# Centralized Governance

Policies are centrally maintained.

Repositories consume policies through:

```text
platform-pipelines
```

This prevents:

- inconsistent standards
- pipeline drift
- local bypassing
- shadow governance

---

# Module-Only Infrastructure

Application teams consume approved modules.

Example:

```hcl
module "ec2" {
  source = "git::ssh://..."
}
```

Instead of:

```hcl
resource "aws_instance" "example" {}
```

This enables:

- reusable standards
- secure defaults
- operational consistency
- controlled infrastructure evolution

---

# Private Networking First

The platform follows zero-trust networking principles.

Examples:

- no public EC2
- no SSH ingress
- SSM-first operations
- private EKS endpoints
- private databases
- private OpenSearch
- WAF-protected ingress

---

# Security by Default

Security controls are enforced automatically.

Examples:

- KMS encryption
- IMDSv2
- backup retention
- deletion protection
- CloudTrail
- GuardDuty
- Security Hub
- least privilege IAM
- WAF protection
- immutable container images

---

# AWS Plan Policy Domains

Current AWS governance domains include:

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

# Governance Domain

The governance domain contains enterprise account-level controls.

Examples:

```text
governance/
├── account-baseline/
├── organizations/
├── scp/
└── tagging/
```

Purpose:

- AWS Organizations governance
- SCP enforcement
- account vending controls
- enterprise tagging standards
- foundational security services

---

# Policy Standards

All enterprise Rego policies follow consistent standards.

Example structure:

```rego
package aws.ec2.no_public_ip

# Purpose:
# Scope:
# Enterprise rules:
# Note:

deny[msg] {
  ...
}

is_delete(resource) {
  resource.change.actions == ["delete"]
}
```

---

# Rego Development Standards

# Safe Object Access

Policies use:

```rego
object.get()
```

instead of unsafe direct access.

Example:

```rego
kms_key_id := object.get(resource.change.after, "kms_key_id", "")
```

---

# Delete Handling

Policies ignore destroy operations unless explicitly required.

Standard helper:

```rego
is_delete(resource) {
  resource.change.actions == ["delete"]
}
```

---

# Readable Deny Messages

Policies should produce operationally useful messages.

Example:

```text
aws_db_instance.prod-db must set storage_encrypted = true.
```

---

# Enterprise Pipeline Integration

Policies are executed through centralized GitLab pipelines.

Example workflow:

```text
Developer Commit
   ↓
GitLab Shared Pipeline
   ↓
Source Policies
   ↓
Terraform Plan
   ↓
tfplan.json
   ↓
Plan Policies
   ↓
Security Scans
   ↓
Manual Approval
   ↓
Terraform Apply
```

---

# Policy Execution

# Run Source Policies

Example:

```bash
conftest test . \
  --policy terraform/live/source \
  --all-namespaces
```

---

# Generate Terraform Plan JSON

```bash
terraform plan -out=tfplan.binary

terraform show -json tfplan.binary > tfplan.json
```

---

# Run Plan Policies

```bash
conftest test tfplan.json \
  --policy terraform/plan/aws \
  --all-namespaces
```

---

# Validate Rego

```bash
opa check .
```

---

# Format Rego

```bash
opa fmt -w .
```

---

# Enterprise Operational Model

# Terraform Responsibilities

Terraform manages:

- cloud infrastructure
- networking
- IAM
- storage
- Kubernetes clusters
- databases
- infrastructure lifecycle

---

# AWX/Ansible Responsibilities

AWX/Ansible manages:

- server configuration
- agent deployment
- patching
- middleware configuration
- operational automation
- day-2 operations

---

# GitOps Responsibilities

Future GitOps platform:

- Helm deployments
- ArgoCD synchronization
- Kubernetes application onboarding
- namespace governance
- cluster policy enforcement

---

# Enterprise Networking Model

# Foundation Repositories

Responsible for:

- VPC
- subnets
- route tables
- NAT gateways
- VPC endpoints
- IPAM

---

# Workload Repositories

Consume shared networking through:

```hcl
data "aws_vpc" ...
data "aws_subnet" ...
terraform_remote_state
```

This prevents duplicated networking and inconsistent endpoint management.

---

# Future Expansion

Planned future governance areas:

- Azure governance
- GCP governance
- Kubernetes admission controls
- Helm policy validation
- ArgoCD governance
- FinOps controls
- AI/ML governance
- Firewall Manager
- Security Lake
- Verified Access
- multi-cloud governance
- workload identity governance
- service mesh governance

---

# Important Principle

These policies are intentionally designed for:

- enterprise platform engineering
- large-scale AWS environments
- centralized governance
- reusable infrastructure platforms
- multi-account cloud operations
- security-first infrastructure management

They are not optimized for small standalone lab environments.

The objective is:

```text
secure
consistent
auditable
reusable
scalable
governed
enterprise-ready infrastructure
```