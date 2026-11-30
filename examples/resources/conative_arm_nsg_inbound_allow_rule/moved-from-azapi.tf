# Before: the rule was managed as an azapi_resource, with a priority chosen by hand.
#
# resource "azapi_resource" "https_from_gateway" {
#   type      = "Microsoft.Network/networkSecurityGroups/securityRules@2024-07-01"
#   name      = "allow-https-from-gateway"
#   parent_id = azurerm_network_security_group.shared.id
#   body = {
#     properties = { ... }
#   }
# }

# After: the same rule as a conative resource. The moved block takes the rule over with
# its priority; the plan shows no change and the apply writes nothing to Azure. Keep the
# azapi provider in required_providers until this has been applied.
resource "conative_arm_nsg_inbound_allow_rule" "https_from_gateway" {
  network_security_group_id = azurerm_network_security_group.shared.id
  name                      = "allow-https-from-gateway"

  protocol                = "Tcp"
  description             = "HTTPS from the application gateway subnet"
  source_port_range       = "*"
  destination_port_ranges = ["443", "8443"]
  source_address_prefix   = "10.10.1.0/24"

  destination_application_security_group_ids = [
    azurerm_application_security_group.web.id,
  ]
}

moved {
  from = azapi_resource.https_from_gateway
  to   = conative_arm_nsg_inbound_allow_rule.https_from_gateway
}
