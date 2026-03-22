# Policy ID  : azure-nsg-no-open-ingress
# Severity   : HIGH
# Description: Network Security Groups must not allow inbound traffic from any source (0.0.0.0/0 or *).
#              Open ingress rules expose services to the entire internet.
# CIS Control: CIS Azure Benchmark v2.0 — 6.2, 6.3
# Remediation: Replace source_address_prefix = "*" with specific CIDR ranges

package azure

import future.keywords.contains
import future.keywords.if

open_sources := {"*", "0.0.0.0/0", "Internet", "Any"}

# Collect all NSG resources
nsgs contains resource if {
  resource := input.resource_changes[_]
  resource.type == "azurerm_network_security_group"
  resource.change.actions[_] != "delete"
}

# Deny NSGs with inbound Allow rules sourced from open ranges
deny contains msg if {
  nsg := nsgs[_]
  rule := nsg.change.after.security_rule[_]
  rule.direction == "Inbound"
  rule.access == "Allow"
  open_sources[rule.source_address_prefix]
  msg := sprintf(
    "[HIGH] azure-nsg-no-open-ingress: NSG '%s' has rule '%s' that allows inbound traffic from '%s' to port '%s'. Restrict to specific CIDR ranges.",
    [nsg.address, rule.name, rule.source_address_prefix, rule.destination_port_range]
  )
}
