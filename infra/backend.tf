# Remote state stored in Azure Storage
# Populate these values via environment variables or a backend config file:
#   terraform init -backend-config=backend.conf
#
# Example backend.conf (never commit real values):
#   resource_group_name  = "tfstate-rg"
#   storage_account_name = "tfstateXXXXXX"
#   container_name       = "tfstate"
#   key                  = "devsecops-pipeline/terraform.tfstate"

terraform {
  backend "azurerm" {
    # Values injected at runtime via -backend-config or environment variables:
    # ARM_RESOURCE_GROUP_NAME, ARM_STORAGE_ACCOUNT_NAME, etc.
  }
}
