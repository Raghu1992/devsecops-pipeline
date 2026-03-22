variable "location" {
  description = "Azure region to deploy resources"
  type        = string
  default     = "canadacentral"
}

variable "environment" {
  description = "Deployment environment (dev, test, prod)"
  type        = string
  validation {
    condition     = contains(["dev", "test", "prod"], var.environment)
    error_message = "Environment must be one of: dev, test, prod."
  }
}

variable "owner" {
  description = "Team or individual responsible for these resources"
  type        = string
}

variable "cost_center" {
  description = "Cost center for billing allocation"
  type        = string
}

variable "allowed_ip_ranges" {
  description = "IP ranges allowed to access Key Vault and Storage (CIDR notation)"
  type        = list(string)
  default     = []
}

variable "admin_object_id" {
  description = "Azure AD object ID of the admin user or group for Key Vault access policies"
  type        = string
}
