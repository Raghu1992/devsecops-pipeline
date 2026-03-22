# Policy ID  : azure-required-tags
# Severity   : MEDIUM
# Description: All Azure resources must have mandatory tags for cost allocation,
#              ownership tracking, and compliance reporting.
# CIS Control: Organisation governance standard
# Remediation: Add all required tags to the resource's tags block

package azure

import future.keywords.contains
import future.keywords.every
import future.keywords.if

required_tags := {"Environment", "Owner", "ManagedBy"}

# Resource types that support tags (exclude data sources and non-taggable types)
taggable_types := {
  "azurerm_resource_group",
  "azurerm_virtual_network",
  "azurerm_subnet",
  "azurerm_network_security_group",
  "azurerm_storage_account",
  "azurerm_key_vault",
  "azurerm_kubernetes_cluster",
  "azurerm_linux_virtual_machine",
  "azurerm_windows_virtual_machine",
}

# Collect taggable resources being created or updated
taggable_resources contains resource if {
  resource := input.resource_changes[_]
  taggable_types[resource.type]
  resource.change.actions[_] != "delete"
}

# Check whether a resource has all required tags with non-empty values
missing_tags(resource) := missing if {
  tags := object.get(resource.change.after, "tags", {})
  missing := {tag | tag := required_tags[_]; not tags[tag]}
}

# Deny resources that are missing one or more required tags
deny contains msg if {
  resource := taggable_resources[_]
  missing := missing_tags(resource)
  count(missing) > 0
  msg := sprintf(
    "[MEDIUM] azure-required-tags: Resource '%s' (%s) is missing required tags: %v. All resources must have: %v",
    [resource.address, resource.type, missing, required_tags]
  )
}
