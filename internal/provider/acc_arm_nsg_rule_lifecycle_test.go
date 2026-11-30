package provider

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

func directions() map[string]string {
	return map[string]string{"inbound": "Inbound", "outbound": "Outbound"}
}

// onePutWithoutCondition checks that exactly one write, an unconditional PUT, reached
// the fake since the mark.
func onePutWithoutCondition(mark *int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		w := acc.AzureNetwork.Journal.WritesSince(*mark)
		if len(w) != 1 || w[0].Method != http.MethodPut || w[0].IfNoneMatch != "" || w[0].IfMatch != "" {
			return fmt.Errorf("writes %+v, want one unconditional PUT", w)
		}
		return nil
	}
}

func TestAccARMRuleLifecycle(t *testing.T) {
	accPreCheck(t)
	for typ, dir := range directions() {
		t.Run(typ, func(t *testing.T) {
			nsg := newNSG(t)
			acc.AzureNetwork.Seed(nsg, seedRule("first", dir, 100))
			rule := armRule{Type: typ, NSG: nsg}
			ruleID := nsg + "/securityRules/web"
			oneDestination := strings.Replace(armBody, `["443", "80"]`, `["8443"]`, 1)
			changed := armRule{Type: typ, NSG: nsg, Body: oneDestination}
			renamed := armRule{Type: typ, NSG: nsg, Name: "api", Body: oneDestination}
			lowerNSG := strings.Replace(nsg, "resourceGroups", "resourcegroups", 1)
			caseOnly := armRule{Type: typ, NSG: strings.ToUpper(lowerNSG[:1]) + lowerNSG[1:], Name: "API", Body: oneDestination}
			var mark int
			setMark := func() { mark = armMark() }

			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: armProviderFactories(),
				Steps: []resource.TestStep{
					{
						ConfigVariables: armVariables(), Config: armConfigOf(rule),
						Check: resource.ComposeTestCheckFunc(
							resource.TestCheckResourceAttr(rule.address(), "priority", "101"),
							fakePriority(ruleID, 101),
						),
					},
					{
						// import by the full ID gives the same state
						ConfigVariables: armVariables(), Config: armConfigOf(rule),
						ResourceName: rule.address(), ImportState: true, ImportStateVerify: true,
					},
					{
						// a changed port is an in-place update at the same priority, one unconditional PUT
						PreConfig:       setMark,
						ConfigVariables: armVariables(), Config: armConfigOf(changed),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rule.address(), plancheck.ResourceActionUpdate),
						}},
						Check: resource.ComposeTestCheckFunc(
							resource.TestCheckResourceAttr(rule.address(), "priority", "101"),
							resource.TestCheckResourceAttr(rule.address(), "destination_port_ranges.#", "1"),
							fakePriority(ruleID, 101),
							onePutWithoutCondition(&mark),
						),
					},
					{
						// drift made outside Terraform shows in the plan
						PreConfig: func() {
							acc.AzureNetwork.Edit(ruleID, func(r *azureRule) { r.Properties["destinationPortRanges"] = []any{"9443"} })
						},
						ConfigVariables: armVariables(), Config: armConfigOf(changed),
						PlanOnly: true, ExpectNonEmptyPlan: true,
					},
					{
						// applying again writes the configured value back
						ConfigVariables: armVariables(), Config: armConfigOf(changed),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rule.address(), plancheck.ResourceActionUpdate),
						}},
					},
					{
						// a rule deleted outside Terraform is planned for creation
						PreConfig:       func() { acc.AzureNetwork.Delete(ruleID) },
						ConfigVariables: armVariables(), Config: armConfigOf(changed),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rule.address(), plancheck.ResourceActionCreate),
						}},
						Check: resource.TestCheckResourceAttr(rule.address(), "priority", "101"),
					},
					{
						// a new name replaces the rule
						ConfigVariables: armVariables(), Config: armConfigOf(renamed),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction(rule.address(), plancheck.ResourceActionReplace),
						}},
						Check: resource.ComposeTestCheckFunc(
							resource.TestCheckResourceAttr(rule.address(), "name", "api"),
							resource.TestCheckResourceAttr(rule.address(), "id", nsg+"/securityRules/api"),
							func(*terraform.State) error {
								if _, ok := acc.AzureNetwork.Rule(ruleID); ok {
									return fmt.Errorf("the old rule is still there")
								}
								return nil
							},
						),
					},
					{
						// a change of letter case only in the group ID and the name plans nothing and writes nothing
						PreConfig:       setMark,
						ConfigVariables: armVariables(), Config: armConfigOf(caseOnly),
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
						Check: resource.ComposeTestCheckFunc(
							resource.TestCheckResourceAttr(rule.address(), "network_security_group_id", nsg),
							resource.TestCheckResourceAttr(rule.address(), "name", "api"),
							armNoWritesSince(&mark),
							func(*terraform.State) error {
								for _, r := range armRequestsSince(mark) {
									if !strings.HasPrefix(r, "GET ") {
										return fmt.Errorf("unexpected request %s", r)
									}
								}
								return nil
							},
						),
					},
				},
				CheckDestroy: func(*terraform.State) error {
					if n := len(acc.AzureNetwork.Rules(nsg)); n != 1 {
						return fmt.Errorf("%d rules left, want only the one created outside Terraform", n)
					}
					return nil
				},
			})
		})
	}
}

// An import block with the ID as typed (here with resourcegroups in lower case) gives
// an empty plan for a configuration that spells the group ID differently.
func TestAccARMImportKeepsTheIDAsTyped(t *testing.T) {
	accPreCheck(t)
	for typ, dir := range directions() {
		t.Run(typ, func(t *testing.T) {
			nsg := newNSGIn(t, fmt.Sprintf("İmport-ağ-%s-%d", typ, armCounter.Add(1)))
			acc.AzureNetwork.Seed(nsg, seedRule("web", dir, 345))
			typed := strings.Replace(nsg, "resourceGroups", "resourcegroups", 1) + "/securityRules/web"
			rule := armRule{Type: typ, NSG: nsg}
			importBlock := fmt.Sprintf(`
import {
  to = %s
  id = %q
}
`, rule.address(), typed)
			mark := armMark()
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: armProviderFactories(),
				Steps: []resource.TestStep{{
					ConfigVariables: armVariables(), Config: armConfigOf(rule) + importBlock,
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(rule.address(), plancheck.ResourceActionNoop),
					}},
					Check: resource.ComposeTestCheckFunc(
						resource.TestCheckResourceAttr(rule.address(), "id", typed),
						resource.TestCheckResourceAttr(rule.address(), "network_security_group_id", strings.TrimSuffix(typed, "/securityRules/web")),
						resource.TestCheckResourceAttr(rule.address(), "priority", "345"),
						resource.TestCheckResourceAttr(rule.address(), "source_port_range", "*"),
						resource.TestCheckResourceAttr(rule.address(), "destination_address_prefix", "VirtualNetwork"),
						armNoWritesSince(&mark),
					),
				}},
			})
		})
	}
}

func TestAccARMImportRefusesOtherRules(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, seedRule("in", "Inbound", 300))
	acc.AzureNetwork.Seed(nsg, denyRule("deny", "Outbound", 300))
	out := armRule{Type: "outbound", NSG: nsg, Name: "in"}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{
				ConfigVariables: armVariables(), Config: armConfigOf(out),
				ResourceName: out.address(), ImportState: true, ImportStateId: nsg + "/securityRules/in",
				ExpectError: errorText(`is an Inbound Allow rule, not an outbound Allow rule`),
			},
			{
				ConfigVariables: armVariables(), Config: armConfigOf(out),
				ResourceName: out.address(), ImportState: true, ImportStateId: nsg + "/securityRules/deny",
				ExpectError: errorText(`Cannot import the security rule`),
			},
			{
				ConfigVariables: armVariables(), Config: armConfigOf(out),
				ResourceName: out.address(), ImportState: true, ImportStateId: nsg,
				ExpectError: errorText(`is not a security rule ID`),
			},
		},
	})
}

func TestAccARMDestroyWhenAlreadyGone(t *testing.T) {
	accPreCheck(t)
	for name, remove := range map[string]func(nsg string){
		"rule":  func(nsg string) { acc.AzureNetwork.Delete(nsg + "/securityRules/web") },
		"group": func(nsg string) { acc.AzureNetwork.RemoveNSG(nsg) },
	} {
		t.Run(name, func(t *testing.T) {
			nsg := newNSG(t)
			rule := armRule{NSG: nsg}
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: armProviderFactories(),
				Steps: []resource.TestStep{
					{ConfigVariables: armVariables(), Config: armConfigOf(rule)},
					{
						PreConfig:       func() { remove(nsg) },
						ConfigVariables: armVariables(), Config: armProviderConfig(),
					},
				},
			})
		})
	}
}

// The provider reads a rule that changed direction or access outside Terraform as an
// error, not as drift it could repair.
func TestAccARMRuleNoLongerAllow(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	rule := armRule{NSG: nsg}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: armConfigOf(rule)},
			{
				PreConfig:       func() { acc.AzureNetwork.Edit(nsg+"/securityRules/web", func(r *azureRule) { r.Access = "Deny" }) },
				ConfigVariables: armVariables(), Config: armConfigOf(rule),
				ExpectError: errorText(`The security rule is no longer an inbound Allow rule`),
			},
			{
				PreConfig:       func() { acc.AzureNetwork.Delete(nsg + "/securityRules/web") },
				ConfigVariables: armVariables(), Config: armProviderConfig(),
			},
		},
	})
}

// A name or group that is unknown at plan time may change, so the plan replaces the rule
// instead of updating the old one in place.
func TestAccARMUnknownIdentityReplaces(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	config := func(name string) string {
		return armProviderConfig() + fmt.Sprintf(`
resource "terraform_data" "name" {
  input = %q
}

resource "conative_arm_nsg_inbound_allow_rule" "r" {
  network_security_group_id = %q
  name                      = terraform_data.name.output
%s
}
`, name, nsg, armBody)
	}
	address := armRule{}.address()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: config("web")},
			{
				ConfigVariables: armVariables(), Config: config("api"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectUnknownValue(address, tfjsonpath.New("name")),
					plancheck.ExpectResourceAction(address, plancheck.ResourceActionReplace),
				}},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(address, "id", nsg+"/securityRules/api"),
					func(*terraform.State) error {
						if _, ok := acc.AzureNetwork.Rule(nsg + "/securityRules/web"); ok {
							return fmt.Errorf("the old rule is still there")
						}
						if _, ok := acc.AzureNetwork.Rule(nsg + "/securityRules/api"); !ok {
							return fmt.Errorf("the new rule is missing")
						}
						return nil
					},
				),
			},
		},
	})
}
