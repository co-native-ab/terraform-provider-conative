package provider

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestAccARMSameNameDifferentBodyIsNeverOverwritten(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	other := seedRule("web", "Inbound", 300)
	other.Properties["protocol"] = "Udp"
	acc.AzureNetwork.Seed(nsg, other)
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg}), ExpectError: errorText("A security rule with this name already exists")},
			{ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg}), ExpectError: errorText(`a different rule named "web" already exists`)},
		},
	})
	if w := acc.AzureNetwork.Journal.WritesSince(mark); len(w) > 0 {
		t.Errorf("writes: %v", w)
	}
	if r, _ := acc.AzureNetwork.Rule(nsg + "/securityRules/web"); r.Properties["protocol"] != "Udp" || r.Priority != 300 {
		t.Errorf("the existing rule changed: %+v", r)
	}
}

func TestAccARMIdenticalRuleIsAdopted(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, seedRule("WEB", "Inbound", 333))
	rule := armRule{NSG: nsg}
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			PreConfig:       func() { mark = armMark() },
			ConfigVariables: armVariables(), Config: armConfigOf(rule),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(rule.address(), "priority", "333"),
				armNoWritesSince(&mark),
			),
		}},
		CheckDestroy: func(*terraform.State) error {
			if _, ok := acc.AzureNetwork.Rule(nsg + "/securityRules/web"); ok {
				return fmt.Errorf("destroy did not delete the adopted rule")
			}
			return nil
		},
	})
}

func TestAccARMLostReplyIsAdopted(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	rule := armRule{NSG: nsg}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			PreConfig:       acc.AzureNetwork.DropNextReply,
			ConfigVariables: armVariables(), Config: armConfigOf(rule),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(rule.address(), "priority", "100"),
				func(*terraform.State) error {
					if n := len(acc.AzureNetwork.Rules(nsg)); n != 1 {
						return fmt.Errorf("%d rules in the group", n)
					}
					return nil
				},
			),
		}},
	})
}

func TestAccARMCreateErrorSummaries(t *testing.T) {
	accPreCheck(t)
	cases := []struct {
		name, summary, detail string
		setup                 func(nsg string)
	}{
		{"rejected", "Azure rejected the security rule", "InvalidRequestFormat", func(string) { acc.AzureNetwork.FailOperation("InvalidRequestFormat") }},
		{"read refused", "Cannot read the network security group", "AuthorizationFailed", func(string) {
			acc.AzureNetwork.FailNext(http.MethodGet, http.StatusForbidden, "AuthorizationFailed")
		}},
		{"other", "Cannot create the security rule", "AuthorizationFailed", func(nsg string) {
			r := seedRule("web", "Inbound", 300)
			r.State = "Failed"
			acc.AzureNetwork.Seed(nsg, r)
			acc.AzureNetwork.FailNext(http.MethodDelete, http.StatusForbidden, "AuthorizationFailed")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nsg := newNSG(t)
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: armProviderFactories(),
				Steps: []resource.TestStep{
					{
						PreConfig:       func() { c.setup(nsg) },
						ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg}),
						ExpectError: errorText(c.summary),
					},
				},
			})
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: armProviderFactories(),
				Steps: []resource.TestStep{
					{
						PreConfig:       func() { acc.AzureNetwork.Delete(nsg + "/securityRules/web"); c.setup(nsg) },
						ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg}),
						ExpectError: errorText(c.detail),
					},
				},
			})
		})
	}
}

func TestAccARMFailedRuleIsDeletedConditionallyThenCreated(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	r := seedRule("web", "Inbound", 300)
	r.State = "Failed"
	acc.AzureNetwork.Seed(nsg, r)
	etag := acc.AzureNetwork.Etag(nsg)
	rule := armRule{NSG: nsg}
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(), Config: armConfigOf(rule),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(rule.address(), "priority", "100"),
				func(*terraform.State) error {
					w := acc.AzureNetwork.Journal.WritesSince(mark)
					if len(w) != 2 || w[0].Method != http.MethodDelete || w[0].IfMatch != etag || w[1].Method != http.MethodPut || w[1].IfNoneMatch != "*" {
						return fmt.Errorf("writes %+v", w)
					}
					if armPuts(mark) != 1 {
						return fmt.Errorf("%d PUTs", armPuts(mark))
					}
					return nil
				},
			),
		}},
	})
}
