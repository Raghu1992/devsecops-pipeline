# Security Gates Reference

Every pull request targeting `main` must pass all six security gates before it can be merged. Gates are enforced as [required status checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging) in branch protection settings.

## Gate Overview

| # | Gate | Tool | Severity Threshold | Blocks Merge? |
|---|------|------|--------------------|---------------|
| 1 | Secret Scanning | [Gitleaks](https://github.com/gitleaks/gitleaks) | Any finding | Yes |
| 2 | SAST | [Semgrep](https://semgrep.dev) | ERROR level | Yes |
| 3 | IaC Security | [Checkov](https://www.checkov.io) | HIGH / CRITICAL | Yes |
| 4 | IaC Misconfig | [tfsec](https://aquasecurity.github.io/tfsec) | HIGH | Yes |
| 5 | Policy-as-Code | [OPA / Conftest](https://www.conftest.dev) | Any DENY | Yes |
| 6 | Container CVEs | [Trivy](https://aquasecurity.github.io/trivy) | HIGH / CRITICAL | Yes |

## Gate Details

### Gate 1 — Secret Scanning (Gitleaks)

**What it checks:** Scans the full git commit history for secrets, API keys, tokens, and passwords that have ever been committed — not just the current state of the code.

**Why this matters:** Secrets rotated after being committed are still exposed in git history. Scanning the full history prevents this class of credential leaks.

**Configuration:** [`.gitleaks.toml`](../.gitleaks.toml) — includes custom rules for Azure Storage connection strings and SAS tokens.

**On failure:** The entire pipeline stops. Gates 2-6 are skipped until the secret is removed from history (using `git filter-repo`).

---

### Gate 2 — SAST (Semgrep)

**What it checks:** Static analysis of Python application code, Dockerfiles, and Terraform for security anti-patterns including:
- SQL/command injection
- Insecure use of `subprocess`, `eval`, `exec`
- Hardcoded credentials in application code
- Dockerfile security issues (running as root, `ADD` with URLs)
- Terraform patterns Checkov/tfsec don't cover

**Rulesets used:** `p/python`, `p/dockerfile`, `p/terraform`, `p/secrets`

**Output:** SARIF report uploaded to the [GitHub Security tab](../../security/code-scanning).

---

### Gate 3 — IaC Security (Checkov)

**What it checks:** Terraform code against [CIS Azure Benchmark v2.0](https://www.cisecurity.org/benchmark/azure) controls, including:
- Storage: HTTPS only, TLS 1.2, no public blob access, soft delete
- Key Vault: soft delete, purge protection, network ACLs
- NSG: no unrestricted inbound rules
- All resources: managed identity usage over service principals

**Configuration:** [`checkov/.checkov.yaml`](../checkov/.checkov.yaml) — only HIGH and CRITICAL findings fail the build.

**Output:** SARIF report uploaded to the GitHub Security tab. Check IDs and CIS control mappings are included in findings.

---

### Gate 4 — IaC Misconfigurations (tfsec)

**What it checks:** Azure provider-specific Terraform misconfigurations that Checkov may not cover, such as:
- AKS: RBAC disabled, network policy not set
- Storage: soft delete disabled, infrastructure encryption
- Key Vault: diagnostic logging not configured
- NSG: rules allowing ingress from the internet

**PR integration:** tfsec posts findings directly as inline PR comments on the affected Terraform lines, in addition to failing the job.

---

### Gate 5 — Policy-as-Code (OPA/Conftest)

**What it checks:** Custom organisational policies enforced against the resolved Terraform plan JSON (not raw `.tf` files). Running against the plan means policies see the actual computed values after all variable interpolation.

**Policies:** Located in [`policies/terraform/`](../policies/terraform/):

| Policy file | What it enforces |
|-------------|-----------------|
| `deny_public_storage.rego` | No public blob access on storage accounts |
| `deny_open_nsg.rego` | No inbound rules sourced from `*` or `0.0.0.0/0` |
| `require_tags.rego` | `Environment`, `Owner`, `ManagedBy` tags on all resources |
| `deny_http_only.rego` | HTTPS-only on storage accounts |
| `require_tls_minimum.rego` | TLS 1.2 minimum on storage accounts |

**Adding new policies:** See [`policy-authoring-guide.md`](./policy-authoring-guide.md).

---

### Gate 6 — Container Image Scanning (Trivy)

**What it checks:** Builds the Docker image from `app/Dockerfile` and scans for:
- CVEs in OS packages (apt/dpkg)
- CVEs in Python dependencies (from `requirements.txt`)
- Only reports HIGH and CRITICAL severity
- Only unfixed vulnerabilities count against the gate (fixed CVEs have a known patch available)

**Design note:** The multi-stage Dockerfile in `app/` is hardened to produce a clean Trivy report. A clean result demonstrates the hardening was deliberate, not coincidental.

## Branch Protection Setup

To enforce these gates in a real repository:

1. Go to **Settings → Branches → Branch protection rules → Add rule**
2. Set branch name pattern: `main`
3. Enable **Require status checks to pass before merging**
4. Add required check: `Security Gate Summary` (the `gate-summary` job)
5. Enable **Require branches to be up to date before merging**
6. Enable **Restrict who can push to matching branches**

The `gate-summary` job aggregates all six gate results. Only it needs to be the required check — its `needs:` array ensures all gates must pass for it to succeed.
