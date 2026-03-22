# =============================================================================
# DevSecOps Pipeline Demo — Sample Azure Infrastructure
#
# This file intentionally contains a mix of SECURE and INSECURE configurations
# to demonstrate what each scanner catches:
#
#  - Checkov  : CIS Azure Benchmark controls (tags, HTTPS, TLS version, etc.)
#  - tfsec    : Azure-specific misconfigurations (NSG open ports, Key Vault)
#  - Conftest : Custom OPA policies (public blob access, open NSG, tags)
#  - Semgrep  : Not applicable to .tf files; catches issues in app/ code
#
# Resources marked "# [INSECURE - for demo]" are intentionally misconfigured
# to show scanners catching real issues.
# =============================================================================

locals {
  mandatory_tags = {
    Environment = var.environment
    Owner       = var.owner
    CostCenter  = var.cost_center
    ManagedBy   = "terraform"
    Project     = "devsecops-pipeline"
  }
}

# -----------------------------------------------------------------------------
# Resource Group
# -----------------------------------------------------------------------------
resource "azurerm_resource_group" "main" {
  name     = "devsecops-${var.environment}-rg"
  location = var.location
  tags     = local.mandatory_tags
}

# -----------------------------------------------------------------------------
# Networking
# -----------------------------------------------------------------------------
resource "azurerm_virtual_network" "main" {
  name                = "devsecops-${var.environment}-vnet"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  address_space       = ["10.0.0.0/16"]
  tags                = local.mandatory_tags
}

resource "azurerm_subnet" "app" {
  name                 = "app-subnet"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.0.1.0/24"]

  service_endpoints = ["Microsoft.KeyVault", "Microsoft.Storage"]
}

# [INSECURE - for demo] NSG rule allows SSH from any source (0.0.0.0/0)
# Checkov: CKV_AZURE_10, tfsec: azure-network-no-public-ingress
# Conftest: policies/terraform/deny_open_nsg.rego will DENY this
resource "azurerm_network_security_group" "app" {
  name                = "devsecops-${var.environment}-nsg"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = local.mandatory_tags

  security_rule {
    name                       = "allow-https-inbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "10.0.0.0/8"
    destination_address_prefix = "*"
  }

  # [INSECURE - for demo] Open SSH to the world — tfsec and Conftest will flag this
  security_rule {
    name                       = "allow-ssh-insecure"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*" # Should be a specific CIDR, not wildcard
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.app.id
}

# -----------------------------------------------------------------------------
# Key Vault — Securely configured
# -----------------------------------------------------------------------------
resource "random_string" "kv_suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_key_vault" "main" {
  name                = "devsecops-${var.environment}-${random_string.kv_suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  # Security: enable soft delete and purge protection (Checkov: CKV_AZURE_42, CKV_AZURE_110)
  soft_delete_retention_days = 90
  purge_protection_enabled   = true

  # Security: enable RBAC authorisation over access policies (Checkov: CKV2_AZURE_12)
  enable_rbac_authorization = true

  network_acls {
    default_action             = "Deny" # Checkov: CKV_AZURE_109
    bypass                     = "AzureServices"
    virtual_network_subnet_ids = [azurerm_subnet.app.id]
    ip_rules                   = var.allowed_ip_ranges
  }

  tags = local.mandatory_tags
}

data "azurerm_client_config" "current" {}

# -----------------------------------------------------------------------------
# Storage Account — Secure (compliant)
# -----------------------------------------------------------------------------
resource "azurerm_storage_account" "secure" {
  name                     = "devsecops${var.environment}secure"
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "GRS"

  # Security: HTTPS only and minimum TLS 1.2 (Checkov: CKV_AZURE_3, CKV_AZURE_44)
  enable_https_traffic_only = true
  min_tls_version           = "TLS1_2"

  # Security: no public blob access (Checkov: CKV_AZURE_59, Conftest: deny_public_storage)
  allow_nested_items_to_be_public = false

  # Security: shared access key disabled — use Entra ID auth only (Checkov: CKV2_AZURE_40)
  shared_access_key_enabled = false

  blob_properties {
    versioning_enabled = true

    delete_retention_policy {
      days = 30
    }

    container_delete_retention_policy {
      days = 30
    }
  }

  network_rules {
    default_action             = "Deny"
    bypass                     = ["AzureServices"]
    virtual_network_subnet_ids = [azurerm_subnet.app.id]
    ip_rules                   = var.allowed_ip_ranges
  }

  tags = local.mandatory_tags
}

# [INSECURE - for demo] Storage account with public blob access and TLS 1.0
# Checkov: CKV_AZURE_3, CKV_AZURE_44, CKV_AZURE_59
# Conftest: deny_public_storage.rego, deny_http_only.rego, require_tls_minimum.rego will DENY
resource "azurerm_storage_account" "insecure" {
  name                     = "devsecops${var.environment}insec"
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  enable_https_traffic_only       = false # Should be true
  min_tls_version                 = "TLS1_0" # Should be TLS1_2
  allow_nested_items_to_be_public = true  # Should be false

  tags = local.mandatory_tags
}
