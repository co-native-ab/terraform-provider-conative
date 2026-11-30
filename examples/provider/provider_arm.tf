terraform {
  # Ephemeral resources need Terraform 1.10 or later.
  required_version = ">= 1.10.0"

  required_providers {
    azidentity = {
      source  = "co-native-ab/azidentity"
      version = "~> 0.1"
    }
    conative = {
      source = "co-native-ab/conative"
    }
  }
}

provider "azidentity" {}

# One token for Azure Resource Manager, obtained at the start of each run. It is an
# ephemeral value, so it never reaches the plan or the state.
ephemeral "azidentity_default_credential" "resource_manager" {
  scopes = ["https://management.azure.com/.default"]
}

provider "conative" {
  arm = {
    access_token = ephemeral.azidentity_default_credential.resource_manager.access_token
  }
}
