# Policy Authoring Guide

This guide explains how to write new OPA policies for the `policies/terraform/` directory.

## How Conftest Works Here

The CI pipeline runs `terraform show -json tfplan.binary > tfplan.json`, then feeds the plan JSON through `conftest test`. Policies receive the full resolved Terraform plan — meaning variable values are already substituted and all computed values are present.

## Policy File Template

```rego
# Policy ID  : azure-<resource>-<control>
# Severity   : HIGH | MEDIUM | LOW
# Description: One sentence explaining what this policy enforces.
# CIS Control: CIS Azure Benchmark vX.Y — section X.Y (if applicable)
# Remediation: What the engineer should change to fix the violation

package azure

import future.keywords.contains
import future.keywords.if

# 1. Collect the relevant resources from the plan
my_resources contains resource if {
  resource := input.resource_changes[_]
  resource.type == "azurerm_RESOURCE_TYPE"
  resource.change.actions[_] != "delete"
}

# 2. Write the deny rule — use contains + if (future keywords)
deny contains msg if {
  resource := my_resources[_]
  # condition that indicates a violation
  resource.change.after.some_field == "bad_value"
  msg := sprintf(
    "[SEVERITY] policy-id: Resource '%s' has <problem>. <remediation hint>.",
    [resource.address]
  )
}
```

## Key Rules

1. **Package must be `azure`** — Conftest is invoked with `--namespace azure`.

2. **Use `future.keywords`** — Always import `future.keywords.contains` and `future.keywords.if` for the modern `contains`/`if` syntax. This avoids deprecation warnings in OPA 0.58+.

3. **Filter out deletes** — Always exclude resources with `resource.change.actions[_] != "delete"` to avoid false positives on resources being destroyed.

4. **Include severity in message** — Start the deny message with `[HIGH]`, `[MEDIUM]`, or `[LOW]` so CI output is easy to triage.

5. **Test your policy locally** before committing:
   ```bash
   make scan-policy
   ```
   Or directly:
   ```bash
   cd infra && terraform init -backend=false && terraform plan <vars> -out=tfplan.binary
   terraform show -json tfplan.binary > tfplan.json
   conftest test tfplan.json --policy ../policies/terraform --namespace azure --output table
   ```

## Accessing Plan JSON Fields

The Terraform plan JSON structure for a resource looks like:

```json
{
  "address": "azurerm_storage_account.example",
  "type": "azurerm_storage_account",
  "change": {
    "actions": ["create"],
    "after": {
      "name": "mystorageaccount",
      "enable_https_traffic_only": true,
      "min_tls_version": "TLS1_2"
    }
  }
}
```

Access fields via: `resource.change.after.field_name`

Use `object.get(resource.change.after, "field_name", default_value)` when a field may be absent.

## Testing Against Specific Resources

To test your policy only fires on the right resource type, add a `print` statement during development:

```rego
deny contains msg if {
  resource := input.resource_changes[_]
  print("checking:", resource.type, resource.address)
  # ... rest of rule
}
```

Remove `print` statements before committing.
