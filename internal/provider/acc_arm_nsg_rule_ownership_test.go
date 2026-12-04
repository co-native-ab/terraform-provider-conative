package provider

import (
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

const summaryNameTakenText = "A security rule with this name already exists"

// A resource address renamed without a moved block is a create and a destroy that
// Terraform does not order. The create must not take the rule the destroy is about to
// delete: the apply fails, and the next apply creates the rule.
func TestAccARMRenamedAddressDoesNotTakeTheRuleBeingDestroyed(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	ruleID := nsg + "/securityRules/web"
	before, after := armRule{NSG: nsg, Address: "before"}, armRule{NSG: nsg, Address: "after"}
	// The delete arrives after the create has read the group.
	slowDeletes := func() { acc.AzureNetwork.Delay(http.MethodDelete, 300*time.Millisecond) }
	t.Cleanup(func() { acc.AzureNetwork.Delay(http.MethodDelete, 0) })

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: armVariables(), Config: armConfigOf(before), Check: fakePriority(ruleID, 100)},
			{PreConfig: slowDeletes, ConfigVariables: armVariables(), Config: armConfigOf(after), ExpectError: errorText(summaryNameTakenText)},
			{
				ConfigVariables: armVariables(), Config: armConfigOf(after),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(after.address(), "priority", "100"),
					fakePriority(ruleID, 100),
				),
			},
		},
	})
}

// Terraform applies create_before_destroy to the dependencies of a resource that sets
// it. A replaced rule is then created while the old instance still owns the rule of
// that name: the create fails and the rule stays.
func TestAccARMInheritedCreateBeforeDestroyKeepsTheRule(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	ruleID := nsg + "/securityRules/web"
	rule := armRule{NSG: nsg, Timeouts: `
  lifecycle {
    replace_triggered_by = [terraform_data.trigger]
  }`}
	cfg := armConfigOf(rule) + `
variable "generation" {
  type = number
}

resource "terraform_data" "trigger" {
  input = var.generation
}

resource "terraform_data" "dependent" {
  input = ` + rule.address() + `.id

  lifecycle {
    create_before_destroy = true
  }
}
`
	vars := func(generation int) config.Variables {
		v := armVariables()
		v["generation"] = config.IntegerVariable(generation)
		return v
	}
	ruleStays := resource.ComposeTestCheckFunc(
		resource.TestCheckResourceAttr(rule.address(), "priority", "100"),
		fakePriority(ruleID, 100),
	)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: armProviderFactories(),
		Steps: []resource.TestStep{
			{ConfigVariables: vars(1), Config: cfg, Check: ruleStays},
			{ConfigVariables: vars(2), Config: cfg, ExpectError: errorText(summaryNameTakenText)},
			{ConfigVariables: vars(2), Config: cfg, Check: ruleStays},
		},
	})
}

// A name is checked at plan time: it becomes a URL path segment, so only the characters
// Azure allows in a rule name are accepted.
func TestAccARMRuleNameIsChecked(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	mark := armMark()
	for _, name := range []string{"x/../y", "..", "web rule", "-web"} {
		resource.Test(t, resource.TestCase{
			ProtoV6ProviderFactories: armProviderFactories(),
			Steps: []resource.TestStep{{
				ConfigVariables: armVariables(), Config: armConfigOf(armRule{NSG: nsg, Name: name}),
				PlanOnly: true, ExpectError: errorText("must be 1 to 80 characters: letters, digits, underscores, periods and hyphens"),
			}},
		})
	}
	if r := armRequestsSince(mark); len(r) > 0 {
		t.Errorf("a refused name reached Azure: %v", r)
	}
}
