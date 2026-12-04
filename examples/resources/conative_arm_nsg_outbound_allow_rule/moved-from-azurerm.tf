# Before: the rule was managed as an azurerm_network_security_rule, with a priority
# chosen by hand.
#
# resource "azurerm_network_security_rule" "postgres_to_database" {
#   name                        = "allow-postgres-to-database"
#   resource_group_name         = "network"
#   network_security_group_name = "shared"
#   priority                    = 310
#   direction                   = "Outbound"
#   access                      = "Allow"
#   ...
# }

# After: the same rule as a conative resource. The match fields keep their names; drop
# priority, direction, access, resource_group_name and network_security_group_name, and
# name the group by its ID. The moved block takes the rule over with its priority; the
# plan shows no change and the apply writes nothing to Azure. Keep the azurerm provider
# in required_providers until this has been applied.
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
  from = azurerm_network_security_rule.postgres_to_database
  to   = conative_arm_nsg_outbound_allow_rule.postgres_to_database
}
