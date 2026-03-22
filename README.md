# DevSecOps Pipeline with Policy-as-Code

[![Security Gates](https://github.com/Raghu1992/devsecops-pipeline/actions/workflows/security-gates.yml/badge.svg)](https://github.com/Raghu1992/devsecops-pipeline/actions/workflows/security-gates.yml)
[![Terraform Plan](https://github.com/Raghu1992/devsecops-pipeline/actions/workflows/terraform-plan.yml/badge.svg)](https://github.com/Raghu1992/devsecops-pipeline/actions/workflows/terraform-plan.yml)

A production-grade DevSecOps pipeline enforcing **six mandatory security gates** on every pull request. Nothing merges without passing all gates. Findings are surfaced in the GitHub Security tab and as inline PR comments.

---

## Architecture

```
Pull Request
     │
     ▼
┌─────────────────────────────────────────────────────────────┐
│  Gate 1: Secret Scanning (Gitleaks)                         │
│  Scans full git history for API keys, tokens, passwords     │
│  ─────────────────────────────────────────────────────────  │
│  BLOCKS all downstream gates if secrets are found           │
└──────────────────────────────┬──────────────────────────────┘
                               │ (pass)
          ┌────────────────────┼──────────────────────┐
          │                    │                      │
          ▼                    ▼                      ▼
┌─────────────────┐  ┌─────────────────┐  ┌────────────────────┐
│ Gate 2: SAST    │  │ Gate 3: Checkov │  │ Gate 4: tfsec      │
│ (Semgrep)       │  │ CIS Azure       │  │ Azure-specific     │
│                 │  │ Benchmark       │  │ misconfigs         │
└─────────────────┘  └─────────────────┘  └────────────────────┘
          │                    │                      │
          └────────────────────┼──────────────────────┘
                               │
          ┌────────────────────┴──────────────────────┐
          │                                           │
          ▼                                           ▼
┌──────────────────────┐                  ┌───────────────────┐
│ Gate 5: OPA/Conftest │                  │ Gate 6: Trivy     │
│ Custom org policies  │                  │ Container CVE     │
│ on Terraform plan    │                  │ scanning          │
└──────────────────────┘                  └───────────────────┘
          │                                           │
          └───────────────────┬───────────────────────┘
                              ▼
               ┌──────────────────────────┐
               │  Gate Summary Job        │
               │  Posts PR comment with   │
               │  pass/fail table         │
               │  (Required status check) │
               └──────────────────────────┘
```

---

## Security Gates

| # | Gate | Tool | What It Catches | Threshold |
|---|------|------|----------------|-----------|
| 1 | Secret Scanning | Gitleaks | API keys, tokens, passwords in history | Any finding |
| 2 | SAST | Semgrep | Injection, insecure defaults, code vulns | ERROR |
| 3 | IaC Security | Checkov | CIS Azure Benchmark controls | HIGH / CRITICAL |
| 4 | IaC Misconfig | tfsec | Azure-specific Terraform misconfigurations | HIGH |
| 5 | Policy-as-Code | OPA / Conftest | Custom organisational policies (5 policies) | Any DENY |
| 6 | Container Scan | Trivy | CVEs in OS packages and Python dependencies | HIGH / CRITICAL |

Full details: [docs/security-gates.md](docs/security-gates.md)

---

## OPA Policies

Custom policies in [`policies/terraform/`](policies/terraform/) enforce organisational standards beyond what off-the-shelf scanners cover. Policies run against the **resolved Terraform plan JSON** — values are fully interpolated, no false positives from template expressions.

| Policy | Enforces | CIS Control |
|--------|----------|-------------|
| `deny_public_storage.rego` | No public blob access on storage accounts | 3.8 |
| `deny_open_nsg.rego` | No inbound rules from `*` or `0.0.0.0/0` | 6.2, 6.3 |
| `require_tags.rego` | `Environment`, `Owner`, `ManagedBy` on all resources | Governance |
| `deny_http_only.rego` | HTTPS-only on storage accounts | 3.1 |
| `require_tls_minimum.rego` | TLS 1.2 minimum on storage accounts | 3.15 |

---

## Sample PR Comment

When a PR is opened, the `gate-summary` job posts:

```
## Security Gate Results

❌ One or more security gates failed. Review findings before merging.

| Status | Gate                      | Result  |
|--------|---------------------------|---------|
| ✅     | Gate 1 — Secret Scanning  | success |
| ✅     | Gate 2 — SAST             | success |
| ✅     | Gate 3 — Checkov          | success |
| ❌     | Gate 4 — tfsec            | failure |
| ❌     | Gate 5 — Conftest         | failure |
| ✅     | Gate 6 — Trivy            | success |
```

---

## Infrastructure (Scan Target)

[`infra/`](infra/) contains sample Azure Terraform that intentionally mixes secure and insecure configurations to demonstrate each scanner catching real issues:

- **Azure Key Vault** — secure: soft delete, purge protection, RBAC auth, network ACLs
- **Storage (secure)** — HTTPS only, TLS 1.2, no public blobs, shared key disabled
- **Storage (insecure)** — HTTP allowed, TLS 1.0, public blobs enabled — _flagged by Checkov, tfsec, and 3 Conftest policies_
- **NSG** — one rule with `source_address_prefix = "*"` — _flagged by tfsec and `deny_open_nsg.rego`_

---

## Running Locally

All scans mirror exactly what CI runs. No surprises.

```bash
# Run all security scans
make scan-all

# Run individual gates
make scan-secrets      # Gitleaks
make scan-sast         # Semgrep
make scan-iac          # Checkov + tfsec
make scan-policy       # OPA/Conftest (generates terraform plan first)
make scan-container    # Build image + Trivy

# Terraform helpers
make tf-fmt            # Check formatting
make tf-plan           # Run plan with local backend
```

**Prerequisites:** Docker (all tools run in containers — no local installs required)

---

## Repository Structure

```
devsecops-pipeline/
├── .github/
│   ├── workflows/
│   │   ├── security-gates.yml   # 6 mandatory PR security gates
│   │   ├── terraform-plan.yml   # Terraform fmt + validate + plan on PR
│   │   └── release.yml          # Build + push + re-scan on merge to main
│   └── CODEOWNERS
├── infra/                        # Azure Terraform (the scan target)
├── policies/terraform/           # OPA policies (5 custom rules)
├── app/                          # Sample app + hardened Dockerfile
├── checkov/.checkov.yaml         # Checkov configuration
├── .gitleaks.toml                # Gitleaks custom rules
├── Makefile                      # Local developer workflow
└── docs/
    ├── security-gates.md         # Gate-by-gate reference
    └── policy-authoring-guide.md # How to write new OPA policies
```

---

## Skills Demonstrated

`GitHub Actions` · `OPA / Rego` · `Checkov` · `tfsec` · `Semgrep` · `Gitleaks` · `Trivy` · `Terraform` · `Azure` · `Policy-as-Code` · `Docker` · `DevSecOps` · `SARIF`

---

## Part of Azure DevSecOps Portfolio

This is project **4 of 10** in a series of Azure DevSecOps portfolio projects.

| # | Project | Status |
|---|---------|--------|
| 1 | [Azure Landing Zone Factory](https://github.com/Raghu1992/azure-landing-zone-factory) | Done |
| 2 | [Terraform Module Registry](https://github.com/Raghu1992/terraform-module-registry) | Done |
| 3 | [Drift Detection Engine](https://github.com/Raghu1992/drift-detection-engine) | Done |
| **4** | **DevSecOps Pipeline with Policy-as-Code** | **This repo** |
