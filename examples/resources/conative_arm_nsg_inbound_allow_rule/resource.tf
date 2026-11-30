# The rule takes the lowest inbound priority from 100 to 4094 that no inbound rule of the
# group uses. Other configurations can add rules to the same group at the same time.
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

output "https_from_gateway_priority" {
  value = conative_arm_nsg_inbound_allow_rule.https_from_gateway.priority
}
