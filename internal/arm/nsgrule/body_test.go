package nsgrule

import (
	"testing"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

func baseProps() network.RuleProperties {
	return network.RuleProperties{
		Direction: "Inbound", Access: "Allow", Protocol: "Tcp", Description: "web",
		SourcePortRange: "*", DestinationPortRanges: []string{"443", "80"},
		SourceAddressPrefix:                  "10.0.0.0/8",
		DestinationApplicationSecurityGroups: []network.SubResource{{ID: "/subscriptions/a/resourceGroups/rg/providers/Microsoft.Network/applicationSecurityGroups/Web"}},
	}
}

func TestBodyEqual(t *testing.T) {
	a := BodyOf(baseProps())
	same := []struct {
		name string
		edit func(*network.RuleProperties)
	}{
		{"protocol case", func(p *network.RuleProperties) { p.Protocol = "TCP" }},
		{"direction and access case", func(p *network.RuleProperties) { p.Direction, p.Access = "inbound", "ALLOW" }},
		{"singular port as one-entry set", func(p *network.RuleProperties) { p.SourcePortRange, p.SourcePortRanges = "", []string{"*"} }},
		{"port order", func(p *network.RuleProperties) { p.DestinationPortRanges = []string{"80", "443"} }},
		{"duplicate port", func(p *network.RuleProperties) { p.DestinationPortRanges = []string{"80", "443", "80"} }},
		{"prefix case and form", func(p *network.RuleProperties) {
			p.SourceAddressPrefix, p.SourceAddressPrefixes = "", []string{"10.0.0.0/8"}
		}},
		{"ASG ID case", func(p *network.RuleProperties) {
			p.DestinationApplicationSecurityGroups = []network.SubResource{{ID: "/SUBSCRIPTIONS/A/resourcegroups/RG/providers/microsoft.network/applicationsecuritygroups/web"}}
		}},
		{"priority, state and etag are not compared", func(p *network.RuleProperties) { p.Priority, p.ProvisioningState = 300, "Failed" }},
	}
	for _, c := range same {
		t.Run(c.name, func(t *testing.T) {
			p := baseProps()
			c.edit(&p)
			if !a.Equal(BodyOf(p)) {
				t.Errorf("bodies differ:\n%+v\n%+v", a.Normalize(), BodyOf(p).Normalize())
			}
		})
	}

	differ := []struct {
		name string
		edit func(*network.RuleProperties)
	}{
		{"protocol", func(p *network.RuleProperties) { p.Protocol = "Udp" }},
		{"direction", func(p *network.RuleProperties) { p.Direction = "Outbound" }},
		{"access", func(p *network.RuleProperties) { p.Access = "Deny" }},
		{"description", func(p *network.RuleProperties) { p.Description = "Web" }},
		{"no description", func(p *network.RuleProperties) { p.Description = "" }},
		{"source port", func(p *network.RuleProperties) { p.SourcePortRange = "1024-65535" }},
		{"destination ports", func(p *network.RuleProperties) { p.DestinationPortRanges = []string{"443"} }},
		{"source prefix", func(p *network.RuleProperties) { p.SourceAddressPrefix = "10.0.0.0/16" }},
		{"source prefix moved to an extra entry", func(p *network.RuleProperties) { p.SourceAddressPrefixes = []string{"10.1.0.0/16"} }},
		{"destination prefix instead of ASG", func(p *network.RuleProperties) {
			p.DestinationApplicationSecurityGroups, p.DestinationAddressPrefix = nil, "10.0.0.1"
		}},
		{"source ASG", func(p *network.RuleProperties) {
			p.SourceApplicationSecurityGroups = []network.SubResource{{ID: "/x"}}
		}},
		{"destination ASG", func(p *network.RuleProperties) {
			p.DestinationApplicationSecurityGroups = []network.SubResource{{ID: "/other"}}
		}},
		{"source ports moved to destination", func(p *network.RuleProperties) {
			p.SourcePortRange, p.DestinationPortRanges = "", []string{"443", "80", "*"}
		}},
	}
	for _, c := range differ {
		t.Run(c.name, func(t *testing.T) {
			p := baseProps()
			c.edit(&p)
			if a.Equal(BodyOf(p)) {
				t.Errorf("bodies are equal, want a difference")
			}
		})
	}
}

func TestBodyEmptyAndAbsentEqual(t *testing.T) {
	if !(Body{}).Equal(Body{SourcePorts: []string{}, Description: ""}) {
		t.Error("an empty set and no set differ")
	}
}
