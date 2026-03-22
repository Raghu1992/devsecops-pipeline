# Policy ID  : azure-storage-no-public-access
# Severity   : HIGH
# Description: Azure Storage accounts must not allow public blob access.
#              Public blob access exposes data to the internet without authentication.
# CIS Control: CIS Azure Benchmark v2.0 — 3.8
# Remediation: Set allow_nested_items_to_be_public = false on azurerm_storage_account

package azure

import future.keywords.contains
import future.keywords.if

# Collect all storage accounts from the Terraform plan
storage_accounts contains resource if {
  resource := input.resource_changes[_]
  resource.type == "azurerm_storage_account"
  resource.change.actions[_] != "delete"
}

# Deny any storage account that has public blob access enabled
deny contains msg if {
  account := storage_accounts[_]
  account.change.after.allow_nested_items_to_be_public == true
  msg := sprintf(
    "[HIGH] azure-storage-no-public-access: Storage account '%s' has allow_nested_items_to_be_public = true. Set it to false to prevent unauthenticated public access to blobs.",
    [account.address]
  )
}

# Also deny when the field is absent (defaults to true in older provider versions)
deny contains msg if {
  account := storage_accounts[_]
  not account.change.after.allow_nested_items_to_be_public
  msg := sprintf(
    "[HIGH] azure-storage-no-public-access: Storage account '%s' does not explicitly set allow_nested_items_to_be_public. Explicitly set it to false.",
    [account.address]
  )
}
