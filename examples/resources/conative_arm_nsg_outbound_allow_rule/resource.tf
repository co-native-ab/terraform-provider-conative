# The rule takes the lowest outbound priority from 100 to 4094 that no outbound rule of the
# group uses. Other configurations can add rules to the same group at the same time.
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

output "postgres_to_database_priority" {
  value = conative_arm_nsg_outbound_allow_rule.postgres_to_database.priority
}
