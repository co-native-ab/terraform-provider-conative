package provider

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest"
)

// fakePriority checks the priority of a rule in the fake.
func fakePriority(ruleID string, want int64) resource.TestCheckFunc {
	return func(*terraform.State) error {
		r, ok := acc.AzureNetwork.Rule(ruleID)
		if !ok {
			return fmt.Errorf("the rule %s is not in the fake", ruleID)
		}
		if r.Priority != want {
			return fmt.Errorf("the fake holds priority %d, want %d", r.Priority, want)
		}
		return nil
	}
}

func TestAccARMInboundRuleTakesLowestFreePriority(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, seedRule("a", "Inbound", 100))
	acc.AzureNetwork.Seed(nsg, seedRule("b", "Inbound", 102))
	acc.AzureNetwork.Seed(nsg, seedRule("c", "Outbound", 101))
	rule := armRule{NSG: nsg}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(),
			Config:          armConfigOf(rule),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(rule.address(), "priority", "101"),
				resource.TestCheckResourceAttr(rule.address(), "id", nsg+"/securityRules/web"),
				resource.TestCheckResourceAttr(rule.address(), "destination_port_ranges.#", "2"),
				resource.TestCheckNoResourceAttr(rule.address(), "destination_port_range"),
				fakePriority(nsg+"/securityRules/web", 101),
			),
		}},
	})
}

func TestAccARMDenyInRangeBlocksTheClaim(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, denyRule("block-all", "Inbound", 2000))
	mark := armMark()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(),
			Config:          armConfigOf(armRule{NSG: nsg}),
			ExpectError:     errorText(`Cannot claim a priority for the security rule`),
		}, {
			ConfigVariables: armVariables(),
			Config:          armConfigOf(armRule{NSG: nsg}),
			ExpectError:     errorText(`the inbound Deny rule "block-all" at priority 2000`),
		}},
	})
	if w := acc.AzureNetwork.Journal.WritesSince(mark); len(w) > 0 {
		t.Errorf("writes: %v", w)
	}
}

func TestAccARMFullGroupCannotBeClaimed(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	for p := int64(100); p <= 4094; p++ {
		acc.AzureNetwork.Seed(nsg, seedRule(fmt.Sprintf("r%d", p), "Inbound", p))
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(),
			Config:          armConfigOf(armRule{NSG: nsg}),
			ExpectError:     errorText(`Cannot claim a priority for the security rule`),
		}},
	})
}

func TestAccARMSettingsRequiredOnlyOnUse(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{
				Config: `provider "conative" {}
output "unrelated" {
  value = "ok"
}
`,
				Check: resource.TestCheckOutput("unrelated", "ok"),
			},
			{
				Config:      `provider "conative" {}` + armRule{NSG: nsg}.hcl(),
				ExpectError: errorText(`the provider setting arm.access_token is required for this resource: the arm block is not set`),
			},
		},
	})
}

func TestAccARMTokenNotInStateOrLogs(t *testing.T) {
	accPreCheck(t)
	dir := t.TempDir()
	t.Setenv("TF_ACC_TEMP_DIR", dir)
	logPath := acctest.EnableTraceLogs(t, t.TempDir())
	nsg := newNSG(t)
	rule := armRule{NSG: nsg}
	changed := armRule{NSG: nsg, Body: strings.Replace(armBody, `["443", "80"]`, `["443"]`, 1)}
	files := 0
	check := func(s *terraform.State) error {
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if acctest.ContainsSecret(data, acc.ResourceManagerToken) {
			return fmt.Errorf("the state reported by Terraform contains the token")
		}
		files += acctest.AssertNoSecretInFiles(t, dir, acc.ResourceManagerToken, "terraform.tfstate*", "tfplan*")
		return nil
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: armConfigOf(rule), Check: check},
			{ConfigVariables: armVariables(), Config: armConfigOf(changed), Check: check},
			{ConfigVariables: armVariables(), ResourceName: rule.address(), ImportState: true, ImportStateId: nsg + "/securityRules/web"},
		},
	})
	if files == 0 {
		t.Error("no state file was searched")
	}
	acctest.AssertSecretAbsent(t, logPath, acc.ResourceManagerToken)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "resource manager request") {
		t.Error("the log has no request lines, so provider logging was not captured")
	}
}

func TestAccARMWrongTokenIsRefused(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	wrong := armVariables()
	wrong["arm_token"] = acmeVariables()["kv_token"]
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: wrong,
			Config:          armConfigOf(armRule{NSG: nsg}),
			ExpectError:     errorText(`Cannot read the network security group`),
		}},
	})
}

func TestAccARMOutboundRules(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, seedRule("in", "Inbound", 100))
	acc.AzureNetwork.Seed(nsg, denyRule("in-deny", "Inbound", 200))
	out := armRule{Type: "outbound", NSG: nsg, Name: "out"}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			// Only outbound rules count, and an inbound Deny does not block an outbound claim.
			ConfigVariables: armVariables(),
			Config:          armConfigOf(out),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(out.address(), "priority", "100"),
				func(*terraform.State) error {
					r, _ := acc.AzureNetwork.Rule(nsg + "/securityRules/out")
					if r.Direction != "Outbound" || r.Access != "Allow" {
						return fmt.Errorf("the fake holds %s %s", r.Direction, r.Access)
					}
					return nil
				},
			),
		}},
	})

	// An outbound Deny in range blocks an outbound claim.
	nsg2 := newNSG(t)
	acc.AzureNetwork.Seed(nsg2, denyRule("out-deny", "Outbound", 200))
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(),
			Config:          armConfigOf(armRule{Type: "outbound", NSG: nsg2}),
			ExpectError:     errorText(`the outbound Deny rule "out-deny" at priority 200`),
		}},
	})

	// Inbound and outbound rules share a priority on one group.
	nsg3 := newNSG(t)
	out3, in3 := armRule{Type: "outbound", NSG: nsg3, Name: "out"}, armRule{NSG: nsg3, Name: "in", Address: "in"}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(),
			Config:          armConfigOf(out3, in3),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(out3.address(), "priority", "100"),
				resource.TestCheckResourceAttr(in3.address(), "priority", "100"),
			),
		}},
	})
}

// Many rules of one configuration claim in parallel, as several configurations on one
// group would.
func TestAccARMManyRulesClaimDistinctPriorities(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	var rules []armRule
	for i := range 12 {
		rules = append(rules,
			armRule{NSG: nsg, Name: fmt.Sprintf("in%02d", i), Address: fmt.Sprintf("in%02d", i)},
			armRule{Type: "outbound", NSG: nsg, Name: fmt.Sprintf("out%02d", i), Address: fmt.Sprintf("out%02d", i)})
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{{
			ConfigVariables: armVariables(),
			Config:          armConfigOf(rules...),
			Check: func(*terraform.State) error {
				seen := map[string]bool{}
				for _, r := range acc.AzureNetwork.Rules(nsg) {
					k := fmt.Sprintf("%s/%d", r.Direction, r.Priority)
					if seen[k] || r.Priority < 100 || r.Priority > 111 {
						return fmt.Errorf("priority %s is taken twice or out of order", k)
					}
					seen[k] = true
				}
				if len(seen) != 24 {
					return fmt.Errorf("%d rules", len(seen))
				}
				return nil
			},
		}},
	})
}
