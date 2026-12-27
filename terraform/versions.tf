terraform {
  required_version = ">= 1.10"

  # State is in Postgres on xeon, locked there. Run Terraform through vx-tf
  # (Vulnesis/ops tools): onprem/xeon/tfstate/README.md says how.
  backend "pg" {
    schema_name = "cli"
  }

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
  }
}

provider "cloudflare" {
  api_token = var.cloudflare_api_token
}
