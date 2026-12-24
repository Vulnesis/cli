terraform {
  required_version = ">= 1.10" # S3 backend native locking (use_lockfile)

  # Shared state, the same bucket and convention as the other Vulnetix roots.
  backend "s3" {
    bucket                      = "vulnesis-terraform-state"
    key                         = "cli/terraform.tfstate"
    region                      = "auto"
    endpoints                   = { s3 = "https://90297a13d5010a4657f2f4106ca95dac.r2.cloudflarestorage.com" }
    use_path_style              = true
    use_lockfile                = true
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    skip_s3_checksum            = true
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
