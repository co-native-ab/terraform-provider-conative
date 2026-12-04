# Import by the rule's full Azure Resource Manager ID. The rule must be an inbound Allow rule.
terraform import conative_arm_nsg_inbound_allow_rule.https_from_gateway /subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/network/providers/Microsoft.Network/networkSecurityGroups/shared/securityRules/allow-https-from-gateway
