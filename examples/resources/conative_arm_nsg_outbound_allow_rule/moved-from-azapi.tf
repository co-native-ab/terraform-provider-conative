# Before: the rule was managed as an azapi_resource, with a priority chosen by hand.
#
# resource "azapi_resource" "postgres_to_database" {
#   type      = "Microsoft.Network/networkSecurityGroups/securityRules@2024-07-01"
#   name      = "allow-postgres-to-database"
#   parent_id = azurerm_network_security_group.shared.id
#   body = {
#     properties = { ... }
#   }
# }

# After: the same rule as a conative resource. The moved block takes the rule over with
# its priority; the plan shows no change and the apply writes nothing to Azure. Keep the
# azapi provider in required_providers until this has been applied.
resource "conative_arm_nsg_outbound_allow_rule" "postgres_to_database" {
  network_security_group_id = azurerm_network_security_group.shared.id
  name                      = "allow-postgres-to-database"

  protocol                   = "Tcp"
  description                = "PostgreSQL to the database subnet"
  source_port_range          = "*"
  destination_port_range     = "5432"
  source_address_prefix      = "VirtualNetwork"
  destination_address_prefix = "10.20.4.0/24"
}

moved {
  from = azapi_resource.postgres_to_database
  to   = conative_arm_nsg_outbound_allow_rule.postgres_to_database
}
