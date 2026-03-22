# Policy ID  : azure-storage-https-only
# Severity   : HIGH
# Description: Azure Storage accounts must enforce HTTPS-only traffic.
#              Allowing HTTP exposes data in transit to interception attacks.
# CIS Control: CIS Azure Benchmark v2.0 — 3.1
# Remediation: Set enable_https_traffic_only = true on azurerm_storage_account

package azure

import future.keywords.contains
import future.keywords.if

# Collect storage accounts being created or updated
storage_accounts contains resource if {
  resource := input.resource_changes[_]
  resource.type == "azurerm_storage_account"
  resource.change.actions[_] != "delete"
}

# Deny storage accounts with HTTPS-only disabled
deny contains msg if {
  account := storage_accounts[_]
  account.change.after.enable_https_traffic_only == false
  msg := sprintf(
    "[HIGH] azure-storage-https-only: Storage account '%s' has enable_https_traffic_only = false. HTTP access must be disabled to protect data in transit.",
    [account.address]
  )
}
