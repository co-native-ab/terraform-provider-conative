package nsgrule

import (
	"strings"
	"testing"
)

const nsgPath = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/network/providers/Microsoft.Network/networkSecurityGroups/shared"

func TestParseRuleIDKeepsBytes(t *testing.T) {
	cases := []struct {
		name, raw, nsg, rg, rule string
	}{
		{"canonical", nsgPath + "/securityRules/web", nsgPath, "network", "web"},
		{
			"lower-case keywords",
			"/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/network/providers/microsoft.network/networksecuritygroups/shared/securityrules/web",
			"/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/network/providers/microsoft.network/networksecuritygroups/shared",
			"network", "web",
		},
		{
			"mixed case values",
			"/SUBSCRIPTIONS/abc/ResourceGroups/Network-RG/Providers/Microsoft.Network/NetworkSecurityGroups/Shared/SecurityRules/Web-Allow",
			"/SUBSCRIPTIONS/abc/ResourceGroups/Network-RG/Providers/Microsoft.Network/NetworkSecurityGroups/Shared",
			"Network-RG", "Web-Allow",
		},
		{
			"dotted I and other non-ASCII letters in the resource group",
			"/subscriptions/abc/resourceGroups/İstanbul-ağ-Ørsted/providers/Microsoft.Network/networkSecurityGroups/nsg/securityRules/r1",
			"/subscriptions/abc/resourceGroups/İstanbul-ağ-Ørsted/providers/Microsoft.Network/networkSecurityGroups/nsg",
			"İstanbul-ağ-Ørsted", "r1",
		},
		{
			"dotted I in the rule name",
			"/subscriptions/abc/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg/securityRules/İİİ",
			"/subscriptions/abc/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg",
			"rg", "İİİ",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id, err := ParseRuleID(c.raw)
			if err != nil {
				t.Fatalf("ParseRuleID: %v", err)
			}
			if id.Raw != c.raw || id.NSGID != c.nsg || id.ResourceGroup != c.rg || id.Name != c.rule {
				t.Errorf("got %+v", id)
			}
			if id.NSGID+"/"+strings.Split(c.raw, "/")[9]+"/"+id.Name != c.raw {
				t.Errorf("the group ID is not a byte prefix of the raw ID: %q", id.NSGID)
			}
			if _, err := ParseNSGID(id.NSGID); err != nil {
				t.Errorf("the group ID does not parse: %v", err)
			}
		})
	}
}

func TestParseRuleIDRefusesOtherIDs(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":                   "",
		"no leading slash":        strings.TrimPrefix(nsgPath, "/") + "/securityRules/web",
		"trailing slash":          nsgPath + "/securityRules/web/",
		"wrong provider":          strings.Replace(nsgPath, "Microsoft.Network", "Microsoft.Compute", 1) + "/securityRules/web",
		"wrong collection":        strings.Replace(nsgPath, "networkSecurityGroups", "applicationSecurityGroups", 1) + "/securityRules/web",
		"wrong child":             nsgPath + "/defaultSecurityRules/web",
		"missing segments":        "/subscriptions/abc/resourceGroups/rg/securityRules/web",
		"empty name":              nsgPath + "/securityRules/",
		"empty resource group":    "/subscriptions/abc/resourceGroups//providers/Microsoft.Network/networkSecurityGroups/nsg/securityRules/web",
		"a group ID":              nsgPath,
		"a deeper ID":             nsgPath + "/securityRules/web/extra",
		"subscriptions misspelt":  strings.Replace(nsgPath, "subscriptions", "subscription", 1) + "/securityRules/web",
		"resourceGroups misspelt": strings.Replace(nsgPath, "resourceGroups", "resourceGroup", 1) + "/securityRules/web",
		"providers misspelt":      strings.Replace(nsgPath, "providers", "provider", 1) + "/securityRules/web",
	} {
		t.Run(name, func(t *testing.T) {
			if id, err := ParseRuleID(raw); err == nil {
				t.Errorf("ParseRuleID(%q) = %+v, want an error", raw, id)
			}
		})
	}
}

func TestParseNSGID(t *testing.T) {
	id, err := ParseNSGID(nsgPath)
	if err != nil {
		t.Fatal(err)
	}
	if id.Raw != nsgPath || id.Subscription != "00000000-0000-0000-0000-000000000000" || id.ResourceGroup != "network" || id.Name != "shared" {
		t.Errorf("got %+v", id)
	}
	for _, raw := range []string{"", nsgPath + "/", nsgPath + "/securityRules/web", "/subscriptions/abc/resourceGroups/rg"} {
		if _, err := ParseNSGID(raw); err == nil {
			t.Errorf("ParseNSGID(%q) succeeded, want an error", raw)
		}
	}
}
