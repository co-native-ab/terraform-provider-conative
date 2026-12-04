# Import by the rule's full Azure Resource Manager ID. The rule must be an outbound Allow rule.
terraform import conative_arm_nsg_outbound_allow_rule.postgres_to_database /subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/network/providers/Microsoft.Network/networkSecurityGroups/shared/securityRules/allow-postgres-to-database
