# Terraform Plan Governance Policies

# Purpose

This directory contains enterprise-grade Open Policy Agent (OPA) Rego policies that validate Terraform execution plans (`tfplan.json`) before infrastructure deployment.

These policies enforce:

- Enterprise cloud governance
- Security baselines
- Compliance standards
- Network architecture controls
- Platform engineering standards
- Operational guardrails
- Infrastructure consistency
- Zero-trust and private networking models

The policies in this directory are designed for large-scale enterprise Terraform platforms where infrastructure provisioning must follow centrally governed standards.

---

# Scope

These policies validate:

```text
terraform show -json tfplan.binary > tfplan.json
```

The policies evaluate:

- Terraform resource changes
- Resource configuration
- Security posture
- Encryption controls
- Public exposure
- IAM permissions
- Logging configuration
- Backup configuration
- Governance services
- Platform architecture standards

This layer validates the **planned infrastructure behavior**, not the Terraform source code itself.

---

# Enterprise Policy Architecture

The enterprise governance model is intentionally separated into multiple policy layers.

---

# 1. Source Policies

Location:

```text
terraform/live/source/
terraform/modules/source/
```

Purpose:

Validate Terraform source code itself.

Examples:

- deny raw resources
- require approved modules
- backend enforcement
- module structure validation
- provider restrictions
- documentation standards

These policies run BEFORE Terraform plan creation.

---

# 2. Plan Policies (This Directory)

Location:

```text
terraform/plan/
```

Purpose:

Validate actual infrastructure behavior from Terraform plans.

Examples:

- encryption enforcement
- IMDSv2 enforcement
- private networking
- IAM restrictions
- backup policies
- logging requirements
- WAF enforcement
- EKS standards
- RDS standards
- OpenSearch standards

These policies validate what Terraform will actually deploy.

---

# Enterprise Workflow

```text
Developer
   ↓
Terraform Code
   ↓
Source Policies
   ↓
terraform init
   ↓
terraform plan
   ↓
tfplan.json
   ↓
Plan Policies (This Directory)
   ↓
Approved Infrastructure
```

---

# Enterprise Design Principles

# Module-Only Infrastructure

Enterprise live repositories must consume approved Terraform modules.

Direct raw resource creation is restricted through separate source policies.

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

---

# Private Networking First

The platform follows a zero-trust private networking model.

Examples:

- No public EC2 instances
- No inbound SSH
- SSM-first operations
- Private EKS endpoints
- Private database access
- Private OpenSearch domains

Public exposure must occur only through approved ingress layers:

- ALB
- API Gateway
- WAF

---

# Centralized Governance

Policies are centrally managed through:

```text
platform-policies
```

Pipelines consume shared governance libraries from:

```text
platform-pipelines
```

This prevents individual repositories from bypassing enterprise standards.

---

# Cloud-Specific Structure

Policies are organized by cloud provider and service domain.

Structure:

```text
terraform/plan/aws/
```

Reason:

Infrastructure behavior is cloud-specific.

Examples:

- aws_instance
- aws_kms_key
- aws_eks_cluster
- aws_lb
- aws_rds_instance

This architecture supports future expansion into:

```text
terraform/plan/azure/
terraform/plan/gcp/
```

---

# Directory Structure

```text
terraform/plan/aws/
├── common/
├── ec2/
├── s3/
├── kms/
├── iam/
├── network/
├── cloudwatch/
├── cloudtrail/
├── config/
├── guardduty/
├── securityhub/
├── acm/
├── alb/
├── api-gateway/
├── backup/
├── ecr/
├── ecs/
├── efs/
├── eks/
├── elasticache/
├── lambda/
├── nlb/
├── opensearch/
├── rds/
├── redshift/
├── route53/
├── secretsmanager/
├── sns/
├── sqs/
├── waf/
└── governance/
```

---

# Policy Naming Standards

Policies follow enterprise naming standards.

Examples:

```text
encryption.rego
logging-required.rego
no-public-access.rego
deletion-protection.rego
backup-required.rego
```

Policy names describe:

- security requirement
- operational control
- governance rule
- compliance behavior

---

# Common Policy Pattern

Policies follow a consistent enterprise structure.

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

# Enterprise Rego Standards

# Required Elements

All enterprise policies should include:

- package declaration
- purpose section
- scope section
- enterprise rules section
- operational notes
- readable deny messages
- delete handling

---

# Safe Terraform Parsing

Policies use safe access patterns:

```rego
object.get()
```

instead of unsafe direct access.

Example:

```rego
kms_key_id := object.get(resource.change.after, "kms_key_id", "")
```

This prevents runtime failures when attributes are missing.

---

# Delete Handling Standard

Policies ignore destroy operations.

Standard helper:

```rego
is_delete(resource) {
  resource.change.actions == ["delete"]
}
```

Usage:

```rego
not is_delete(resource)
```

---

# Enterprise Policy Categories

# Security Controls

Examples:

- encryption enforcement
- KMS enforcement
- no wildcard IAM
- WAF protection
- secrets rotation
- IMDSv2

---

# Network Controls

Examples:

- no public IPs
- no SSH ingress
- VPC endpoint requirements
- private EKS endpoints
- subnet standards

---

# Compliance Controls

Examples:

- CloudTrail logging
- Config recorder
- GuardDuty
- Security Hub
- log retention
- backup retention

---

# Platform Controls

Examples:

- approved Kubernetes versions
- ALB HTTPS enforcement
- immutable ECR tags
- ECS logging
- Lambda tracing

---

# Governance Controls

Examples:

- SCP enforcement
- account vending standards
- OU governance
- tag inheritance
- required organization services

---

# Enterprise Networking Model

The platform separates:

# Foundation Repositories

Responsible for:

- VPCs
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

Workload repositories should not recreate enterprise networking foundations.

---

# Policy Execution

# Generate Terraform Plan JSON

```bash
terraform plan -out=tfplan.binary

terraform show -json tfplan.binary > tfplan.json
```

---

# Run Conftest

```bash
conftest test tfplan.json \
  --policy terraform/plan/aws \
  --all-namespaces
```

---

# Run OPA Formatting

```bash
opa fmt -w terraform/plan/aws
```

---

# Run OPA Validation

```bash
opa check terraform/plan/aws
```

---

# CI/CD Integration

These policies are intended to run inside centralized GitLab pipelines.

Example flow:

```text
GitLab CI
   ↓
Terraform Plan
   ↓
tfplan.json
   ↓
Conftest
   ↓
OPA Rego Policies
   ↓
Pass / Fail
```

---

# Enterprise Goals

This platform is designed to support:

- Enterprise cloud governance
- Internal developer platforms (IDP)
- Zero-trust infrastructure
- GitOps platforms
- Multi-account AWS environments
- EKS platform engineering
- Shared Terraform modules
- Centralized policy enforcement
- Compliance automation
- Infrastructure standardization

---

# Future Expansion

Planned future policy areas include:

- ECS service mesh governance
- EKS admission controls
- Helm governance
- ArgoCD governance
- Cross-account trust validation
- IAM Access Analyzer
- Firewall Manager
- AWS Verified Access
- Security Lake
- Bedrock governance
- AI workload governance

---

# Important Principle

These policies are not designed for small lab environments.

They are intentionally structured for:

- enterprise-scale AWS platforms
- centralized governance
- platform engineering teams
- security-driven infrastructure operations
- reusable multi-account cloud foundations

The goal is consistent, auditable, governed infrastructure at scale.