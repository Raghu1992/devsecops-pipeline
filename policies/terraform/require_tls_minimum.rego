# Policy ID  : azure-storage-minimum-tls
# Severity   : HIGH
# Description: Azure Storage accounts must enforce a minimum TLS version of 1.2.
#              TLS 1.0 and 1.1 are deprecated and have known vulnerabilities.
# CIS Control: CIS Azure Benchmark v2.0 — 3.15
# Remediation: Set min_tls_version = "TLS1_2" on azurerm_storage_account

package azure

import future.keywords.contains
import future.keywords.if

deprecated_tls := {"TLS1_0", "TLS1_1"}

# Collect storage accounts being created or updated
storage_accounts contains resource if {
  resource := input.resource_changes[_]
  resource.type == "azurerm_storage_account"
  resource.change.actions[_] != "delete"
}

# Deny storage accounts using deprecated TLS versions
deny contains msg if {
  account := storage_accounts[_]
  deprecated_tls[account.change.after.min_tls_version]
  msg := sprintf(
    "[HIGH] azure-storage-minimum-tls: Storage account '%s' uses '%s' which is deprecated. Set min_tls_version = \"TLS1_2\".",
    [account.address, account.change.after.min_tls_version]
  )
}
