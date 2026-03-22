.PHONY: help scan-secrets scan-sast scan-iac scan-policy scan-container scan-all tf-init tf-plan tf-fmt

DOCKER_IMAGE  := devsecops-demo:local
INFRA_DIR     := infra/
POLICY_DIR    := policies/terraform
TF_VARS       := -var="environment=dev" -var="owner=local" -var="cost_center=engineering" -var="admin_object_id=00000000-0000-0000-0000-000000000000"

help: ## Show available make targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# -----------------------------------------------------------------------------
# Individual scan targets (mirror what CI runs)
# -----------------------------------------------------------------------------

scan-secrets: ## Run Gitleaks secret scanning on full git history
	@echo "==> Running Gitleaks..."
	@docker run --rm -v $(PWD):/repo \
		-v $(PWD)/.gitleaks.toml:/config/.gitleaks.toml \
		zricethezav/gitleaks:latest \
		detect --source=/repo --config=/config/.gitleaks.toml --verbose

scan-sast: ## Run Semgrep static analysis
	@echo "==> Running Semgrep..."
	@docker run --rm -v $(PWD):/src \
		returntocorp/semgrep:latest \
		semgrep --config=p/python --config=p/dockerfile --config=p/terraform \
		--error --quiet /src

scan-iac: ## Run Checkov and tfsec against infra/
	@echo "==> Running Checkov..."
	@docker run --rm -v $(PWD):/tf \
		bridgecrew/checkov:latest \
		--config-file /tf/checkov/.checkov.yaml \
		--directory /tf/$(INFRA_DIR)
	@echo ""
	@echo "==> Running tfsec..."
	@docker run --rm -v $(PWD)/$(INFRA_DIR):/tf \
		aquasec/tfsec:latest \
		--minimum-severity HIGH /tf

scan-policy: tf-init tf-plan ## Run OPA/Conftest policies against Terraform plan
	@echo "==> Running Conftest..."
	@cd $(INFRA_DIR) && terraform show -json tfplan.binary > tfplan.json
	@docker run --rm \
		-v $(PWD)/$(INFRA_DIR)/tfplan.json:/data/tfplan.json \
		-v $(PWD)/$(POLICY_DIR):/policy \
		openpolicyagent/conftest:latest \
		test /data/tfplan.json --policy /policy --namespace azure --output table

scan-container: ## Build Docker image and scan with Trivy
	@echo "==> Building Docker image..."
	@docker build -t $(DOCKER_IMAGE) app/
	@echo ""
	@echo "==> Running Trivy..."
	@docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
		aquasec/trivy:latest image \
		--severity HIGH,CRITICAL \
		--exit-code 1 \
		--ignore-unfixed \
		$(DOCKER_IMAGE)

scan-all: scan-secrets scan-sast scan-iac scan-policy scan-container ## Run ALL security scans (mirrors full CI pipeline)
	@echo ""
	@echo "==> All scans complete."

# -----------------------------------------------------------------------------
# Terraform helpers
# -----------------------------------------------------------------------------

tf-init: ## Terraform init (local backend)
	@cd $(INFRA_DIR) && terraform init -backend=false

tf-fmt: ## Check Terraform formatting
	@cd $(INFRA_DIR) && terraform fmt -check -recursive

tf-plan: tf-init ## Run terraform plan (no real Azure credentials needed for local validation)
	@cd $(INFRA_DIR) && terraform plan $(TF_VARS) -out=tfplan.binary
