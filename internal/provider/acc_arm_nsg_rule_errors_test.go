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

// A rule that exists already is someone else's, even when it is identical: create fails
// and writes nothing, and an import block takes the rule over.
func TestAccARMIdenticalRuleIsImportedNotAdopted(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, seedRule("WEB", "Inbound", 333))
	rule := armRule{NSG: nsg}
	imported := armConfigOf(rule) + fmt.Sprintf("\nimport {\n  to = %s\n  id = %q\n}\n", rule.address(), nsg+"/securityRules/web")
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: armConfigOf(rule), ExpectError: errorText(summaryNameTakenText)},
			{ConfigVariables: armVariables(), Config: armConfigOf(rule), ExpectError: errorText("this resource did not create it")},
			{
				ConfigVariables: armVariables(), Config: imported,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(rule.address(), "priority", "333"),
					armNoWritesSince(&mark),
				),
			},
		},
		CheckDestroy: func(*terraform.State) error {
			if _, ok := acc.AzureNetwork.Rule(nsg + "/securityRules/web"); ok {
				return fmt.Errorf("destroy did not delete the imported rule")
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
		{"other", "Cannot create the security rule", "AuthorizationFailed", func(string) {
			acc.AzureNetwork.LeaveFailed("CanceledAndSupersededDueToAnotherOperation")
			acc.AzureNetwork.FailNext(http.MethodDelete, http.StatusForbidden, "AuthorizationFailed")
		}},
		{"operation lost", "Azure rejected the security rule", "The rule may exist in Azure all the same", func(string) {
			acc.AzureNetwork.LoseOperation()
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

// A rule in the Failed state that this create did not write is left alone.
func TestAccARMFailedRuleOfSomeoneElseIsLeftAlone(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	r := seedRule("web", "Inbound", 300)
	r.State = "Failed"
	acc.AzureNetwork.Seed(nsg, r)
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg}), ExpectError: errorText(summaryNameTakenText)},
			{ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg}), ExpectError: errorText("provisioning state Failed")},
		},
	})
	if w := acc.AzureNetwork.Journal.WritesSince(mark); len(w) > 0 {
		t.Errorf("writes: %v", w)
	}
	if got, ok := acc.AzureNetwork.Rule(nsg + "/securityRules/web"); !ok || got.State != "Failed" || got.Priority != 300 {
		t.Errorf("the existing rule changed: %+v, %v", got, ok)
	}
}

// When the create's own write leaves the rule in the Failed state, the create deletes
// it, on the condition that the group has not changed, and writes it again.
func TestAccARMFailedRuleOfThisCreateIsDeletedConditionallyThenCreated(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	rule := armRule{NSG: nsg}
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			PreConfig: func() {
				mark = armMark()
				acc.AzureNetwork.LeaveFailed("CanceledAndSupersededDueToAnotherOperation")
			},
			ConfigVariables: armVariables(), Config: armConfigOf(rule),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(rule.address(), "priority", "100"),
				func(*terraform.State) error {
					w := acc.AzureNetwork.Journal.WritesSince(mark)
					if len(w) != 3 || w[0].Method != http.MethodPut || w[1].Method != http.MethodDelete || w[1].IfMatch == "" ||
						w[2].Method != http.MethodPut || w[2].IfNoneMatch != "*" {
						return fmt.Errorf("writes %+v", w)
					}
					return nil
				},
			),
		}},
	})
}
