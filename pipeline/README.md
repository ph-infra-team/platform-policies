Pipeline Policies
1. Overview

The pipeline/ directory contains the enterprise GitLab CI/CD governance policies used to enforce standardized pipeline behavior across the organization.

These policies are written in:

OPA (Open Policy Agent)
Rego
Executed using Conftest

The purpose of these policies is to ensure that all infrastructure and platform repositories follow approved enterprise CI/CD standards before any Terraform, deployment, or automation workflow is executed.

2. Why Pipeline Policies Exist

In large enterprise environments, unmanaged CI/CD pipelines create major operational and security risks.

Without governance:

Teams can bypass security checks
Pipelines may skip compliance validation
Infrastructure can be deployed without approvals
Shared templates can be removed
Custom apply/destroy jobs can bypass controls
Security scanning can be disabled
Audit consistency is lost

The pipeline/ policy framework exists to prevent these risks by enforcing:

Approved shared pipeline usage
Standardized stages
Mandatory governance workflows
Controlled deployment behavior
Enterprise CI/CD consistency
3. Enterprise Governance Model

The organization uses a centralized platform engineering model.

Shared Responsibility Model
Component	Responsibility
platform-pipelines	Shared CI/CD templates
platform-policies	Governance & policy enforcement
Application/Infra Repos	Infrastructure or application code
GitLab CI/CD	Pipeline execution
Conftest / OPA	Policy evaluation
4. Pipeline Policy Architecture
Developer Push
      ↓
GitLab Pipeline Starts
      ↓
Shared Pipeline Included
      ↓
pipeline-policy-check Executes
      ↓
Conftest Evaluates .gitlab-ci.yml
      ↓
OPA/Rego Policies Validate Pipeline
      ↓
PASS → Continue Pipeline
FAIL → Block Merge / Deployment
5. Repository Structure
pipeline/
├── live/
│   ├── required-includes.rego
│   ├── required-jobs.rego
│   └── required-stages.rego
│
└── modules/
    ├── required-includes.rego
    ├── required-jobs.rego
    └── required-stages.rego
6. Policy Categories

The pipeline policies are separated into two governance models:

Folder	Purpose
pipeline/live	Governance for live infrastructure deployment repositories
pipeline/modules	Governance for reusable Terraform module repositories
7. Live Repository Policies

Policies under:

pipeline/live/

govern actual infrastructure deployment repositories.

Examples:

tf-live-network-dev
tf-live-shared-services-prod
tf-live-eks-platform
tf-live-security-core

These repositories can:

Create infrastructure
Modify infrastructure
Execute apply/destroy
Trigger automation

Because of this, governance is stricter.

8. Module Repository Policies

Policies under:

pipeline/modules/

govern reusable Terraform module repositories.

Examples:

tf-aws-s3-bucket
tf-aws-ec2-instance
tf-aws-vpc
tf-aws-eks-cluster

These repositories are intended to:

Build reusable modules
Validate module quality
Publish certified modules

They do NOT directly manage production infrastructure.

9. Current Policy Types
9.1 Required Includes

Purpose:

Ensure repositories use approved shared pipeline templates.

Example enforcement:

include:
  - project: infra_team/platform-pipelines
    file: terraform/live/aws.yml

This prevents teams from:

bypassing enterprise pipelines
creating unmanaged pipelines
skipping security controls
removing governance enforcement
9.2 Required Jobs

Purpose:

Prevent repositories from overriding protected enterprise jobs.

Examples:

apply
destroy
publish-module
terraform-policy-check
module-plan-policy-check

This ensures critical deployment workflows only come from centrally managed shared templates.

9.3 Required Stages

Purpose:

Enforce enterprise stage ordering and governance workflows.

Examples:

security
governance
compliance
lint
validate
plan
policy
apply
destroy
10. Why Some Stage Policies Are Disabled

The platform architecture evolved to use:

wrapper-owned stages

inside shared pipeline templates.

Example:

include:
  - project: infra_team/platform-pipelines
    file: terraform/live/aws.yml

The shared template now centrally defines:

stages:
  - security
  - governance
  - compliance
  - lint
  - validate
  - plan
  - policy

Because Conftest evaluates raw repository YAML instead of GitLab merged YAML, stage enforcement policies can incorrectly fail even when the final merged pipeline is valid.

For this reason:

required-stages.rego

is currently documented but disabled/commented.

This is intentional enterprise behavior.

11. How Policies Are Executed

Pipeline policies are executed by:

pipeline-policy-check

inside shared pipeline templates.

The job performs:

conftest test .gitlab-ci.yml \
  --policy platform-policies/pipeline/live \
  --all-namespaces

or:

conftest test .gitlab-ci.yml \
  --policy platform-policies/pipeline/modules \
  --all-namespaces
12. Why OPA/Rego Is Used

OPA provides:

centralized governance
policy-as-code
reusable compliance logic
auditability
version-controlled governance
scalable enterprise enforcement

Rego allows governance teams to define organizational standards without modifying application repositories.

13. Enterprise Benefits
Security

Prevents bypassing security pipelines.

Standardization

All repositories follow the same CI/CD model.

Governance

Apply/destroy behavior remains centrally controlled.

Auditability

All policy decisions are version controlled.

Scalability

New repositories automatically inherit governance.

Separation of Duties

Platform teams control pipelines.
Application teams focus on infrastructure code.

14. Example Enforcement Scenario
Developer Attempts
apply:
  script:
    - terraform apply -auto-approve
Policy Result

Pipeline fails.

Reason:

Local apply job definition is not allowed.
Apply must come only from shared live Terraform pipeline.
15. Example Shared Pipeline Enforcement

Required:

include:
  - project: infra_team/platform-pipelines
    file: terraform/live/aws.yml

If removed:

Missing required shared pipeline include.

Pipeline fails immediately.

16. Future Enhancements

Planned future governance capabilities:

merged GitLab YAML validation
forbidden stages
protected branch enforcement
environment-specific governance
deployment freeze windows
approval workflow enforcement
mandatory security jobs
mandatory artifact signing
supply chain validation
runner restrictions
image allowlists
deployment attestation
17. Design Philosophy

The pipeline governance model follows these principles:

Centralized Governance

All critical CI/CD behavior is controlled centrally.

Shift-Left Security

Pipelines are validated before infrastructure execution begins.

Immutable Shared Pipelines

Application teams consume templates but do not redefine governance logic.

Policy-as-Code

Governance rules are version-controlled and auditable.

Enterprise Scalability

New repositories automatically inherit governance standards.

18. Operational Guidelines
DO
Use approved shared pipelines
Keep governance centralized
Use OPA/Rego for policy enforcement
Version control all governance logic
Validate pipelines before merge
DO NOT
Override protected jobs
Remove shared pipeline includes
Disable security stages
Create custom apply/destroy jobs
Bypass enterprise governance
19. Related Repositories
Repository	Purpose
platform-pipelines	Shared GitLab CI/CD templates
platform-images	Standardized runtime images
platform-policies	Governance and policy enforcement
tf-modules	Reusable Terraform modules
tf-live	Environment deployments
20. Summary

The pipeline/ policy framework provides centralized enterprise CI/CD governance using:

OPA
Rego
Conftest
GitLab shared pipelines

It ensures that all repositories:

use approved pipeline templates
follow enterprise governance standards
cannot bypass security controls
maintain consistent deployment workflows
remain auditable and scalable

This repository is a foundational component of the organization's platform engineering and DevSecOps architecture.