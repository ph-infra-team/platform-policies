# Terraform Module Structure Policies

# Purpose

This directory previously contained Rego policies that attempted to validate Terraform module repository structure.

Examples:

- required README.md
- required variables.tf
- required outputs.tf
- required examples/basic
- required examples/basic/main.tf

These policies were originally implemented using OPA/Rego and Conftest.

---

# Why These Policies Were Removed From Active Rego Enforcement

During enterprise pipeline validation, an architectural limitation was identified with how Conftest evaluates Terraform HCL files.

The module source policy pipeline executes Conftest against Terraform `.tf` files individually:

```bash
conftest test $TF_FILES ...
```

This works correctly for:

- Terraform semantic validation
- Terraform resource validation
- Terraform configuration analysis

Examples:

- no backend block
- no provider block
- allowed resource types
- no hardcoded ARNs
- no hardcoded account IDs

However, repository structure validation is fundamentally different.

---

# Problem With Repository Structure Validation In Rego

Repository structure policies require repository-level filesystem awareness.

Examples:

```text
README.md exists
variables.tf exists
outputs.tf exists
examples/basic exists
```

Conftest evaluating individual `.tf` files does not reliably provide:

- repository filesystem context
- cross-file awareness
- directory existence awareness

This caused:

- false positives
- repeated failures per file
- parsing complexity
- brittle policy behavior
- incorrect repository evaluation

Examples of observed failures:

```text
Terraform module must define outputs.tf
Terraform module must define variables.tf
Terraform module repository must include examples/basic
```

even when those files existed correctly.

---

# Enterprise Design Decision

Repository structure validation was intentionally moved from Rego into direct CI/CD pipeline enforcement.

This is the finalized enterprise approach.

---

# Current Enforcement Model

# Rego Responsibilities

OPA/Rego remains responsible for:

- Terraform semantic validation
- resource governance
- provider restrictions
- security rules
- infrastructure policy enforcement

Examples:

```text
no-backend-block.rego
no-provider-block.rego
allowed-resource-types.rego
no-hardcoded-arns.rego
no-hardcoded-account-ids.rego
```

These policies validate Terraform content and infrastructure semantics.

---

# CI/CD Shell Responsibilities

Repository structure validation is now enforced directly inside GitLab CI/CD jobs using shell validation.

Examples:

```bash
test -f README.md
test -f variables.tf
test -f outputs.tf
test -d examples/basic
test -f examples/basic/main.tf
```

If any required file or directory is missing:

```text
Pipeline FAILS
```

This provides:

- deterministic validation
- filesystem-native checks
- simpler operational behavior
- easier debugging
- faster execution
- reduced policy complexity

---

# Why This Is The Preferred Enterprise Model

Enterprise CI/CD platforms typically separate validation responsibilities by tool type.

Examples:

| Validation Type | Recommended Tool |
|---|---|
| File existence | shell/bash |
| Directory structure | shell/bash |
| YAML syntax | yamllint |
| Terraform syntax | terraform validate |
| Terraform semantic governance | OPA/Rego |
| IaC security scanning | Checkov |
| Secret scanning | Gitleaks |
| Container scanning | Trivy/Grype |

This separation keeps governance simpler, faster, and operationally stable.

---

# Important Clarification

The removal of these policies from active Rego enforcement does NOT reduce governance enforcement.

The controls are still mandatory.

They are now enforced through:

```text
GitLab CI/CD pipeline structure validation
```

instead of:

```text
OPA/Rego semantic evaluation
```

The governance requirement remains unchanged.

Only the enforcement mechanism changed.

---

# Current Enterprise Recommendation

# Use Rego For

- Terraform semantics
- resource governance
- infrastructure security
- policy-as-code
- compliance controls

# Use Shell/CI For

- repository structure
- file existence
- directory existence
- pipeline filesystem validation

This is the finalized enterprise governance model for Terraform module repository structure validation.