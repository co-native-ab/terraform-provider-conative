package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	acctestresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

// stubProvider stands in for azapi or azurerm in move tests: one resource type whose
// only attribute is the ID, kept in state exactly as configured.
type stubProvider struct{ name, resourceType string }

func (p stubProvider) Metadata(_ context.Context, _ fwprovider.MetadataRequest, resp *fwprovider.MetadataResponse) {
	resp.TypeName = p.name
}

func (stubProvider) Schema(context.Context, fwprovider.SchemaRequest, *fwprovider.SchemaResponse) {}

func (stubProvider) Configure(context.Context, fwprovider.ConfigureRequest, *fwprovider.ConfigureResponse) {
}

func (p stubProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{func() resource.Resource { return stubResource{p.resourceType} }}
}

func (stubProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }

type stubResource struct{ typeName string }

type stubModel struct {
	ID string `tfsdk:"id"`
}

func (r stubResource) Metadata(_ context.Context, _ resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = r.typeName
}

func (stubResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{Attributes: map[string]rschema.Attribute{"id": rschema.StringAttribute{Required: true}}}
}

func (stubResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m stubModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

func (stubResource) Read(context.Context, resource.ReadRequest, *resource.ReadResponse) {}

func (stubResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m stubModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

func (stubResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}

func moveFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	f := armProviderFactories()
	f["azapi"] = providerserver.NewProtocol6WithError(stubProvider{"azapi", "azapi_resource"})
	f["azurerm"] = providerserver.NewProtocol6WithError(stubProvider{"azurerm", "azurerm_network_security_rule"})
	return f
}

func stubHCL(sourceType, id string) string {
	return fmt.Sprintf(`
resource %q "r" {
  id = %q
}
`, sourceType, id)
}

func movedHCL(sourceType string, target armRule) string {
	return fmt.Sprintf(`
moved {
  from = %s.r
  to   = %s
}
`, sourceType, target.address())
}

func TestAccARMMoveFromAzapiAndAzurerm(t *testing.T) {
	accPreCheck(t)
	for _, source := range []string{"azapi_resource", "azurerm_network_security_rule"} {
		for typ, dir := range directions() {
			t.Run(source+"/"+typ, func(t *testing.T) {
				nsg := newNSG(t)
				acc.AzureNetwork.Seed(nsg, seedRule("web", dir, 777))
				id := nsg + "/securityRules/web"
				target := armRule{Type: typ, NSG: nsg}
				var mark int
				acctestresource.Test(t, acctestresource.TestCase{
					ProtoV6ProviderFactories: moveFactories(),
					TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_8_0)},
					Steps: []acctestresource.TestStep{
						{ConfigVariables: armVariables(), Config: armProviderConfig() + stubHCL(source, id)},
						{
							PreConfig:       func() { mark = armMark() },
							ConfigVariables: armVariables(), Config: armConfigOf(target) + movedHCL(source, target),
							ConfigPlanChecks: acctestresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
								plancheck.ExpectResourceAction(target.address(), plancheck.ResourceActionNoop),
							}},
							Check: acctestresource.ComposeTestCheckFunc(
								acctestresource.TestCheckResourceAttr(target.address(), "priority", "777"),
								acctestresource.TestCheckResourceAttr(target.address(), "id", id),
								acctestresource.TestCheckResourceAttr(target.address(), "destination_address_prefix", "VirtualNetwork"),
								armNoWritesSince(&mark),
							),
						},
					},
				})
			})
		}
	}
}

func TestAccARMMoveKeepsTheIDAsTyped(t *testing.T) {
	accPreCheck(t)
	nsg := newNSGIn(t, fmt.Sprintf("Ağ-İstanbul-%d", armCounter.Add(1)))
	acc.AzureNetwork.Seed(nsg, seedRule("Web", "Inbound", 150))
	lower := strings.ToLower(nsg[:len("/subscriptions/")+len(armTestSubscription)+len("/resourceGroups/")]) + nsg[len("/subscriptions/")+len(armTestSubscription)+len("/resourceGroups/"):]
	id := lower + "/securityRules/web"
	target := armRule{NSG: nsg, Name: "Web"}
	var mark int
	acctestresource.Test(t, acctestresource.TestCase{
		ProtoV6ProviderFactories: moveFactories(),
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_8_0)},
		Steps: []acctestresource.TestStep{
			{ConfigVariables: armVariables(), Config: armProviderConfig() + stubHCL("azapi_resource", id)},
			{
				PreConfig:       func() { mark = armMark() },
				ConfigVariables: armVariables(), Config: armConfigOf(target) + movedHCL("azapi_resource", target),
				ConfigPlanChecks: acctestresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(target.address(), plancheck.ResourceActionNoop),
				}},
				Check: acctestresource.ComposeTestCheckFunc(
					acctestresource.TestCheckResourceAttr(target.address(), "id", id),
					acctestresource.TestCheckResourceAttr(target.address(), "network_security_group_id", lower),
					acctestresource.TestCheckResourceAttr(target.address(), "name", "web"),
					acctestresource.TestCheckResourceAttr(target.address(), "priority", "150"),
					armNoWritesSince(&mark),
				),
			},
		},
	})
}

func TestAccARMMoveRefusals(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, denyRule("deny-all", "Inbound", 4095))
	acc.AzureNetwork.Seed(nsg, seedRule("in", "Inbound", 300))
	cases := []struct {
		name, source, id string
		target           armRule
		want             string
	}{
		{"deny rule", "azapi_resource", nsg + "/securityRules/deny-all", armRule{NSG: nsg, Name: "deny-all"}, "is an Inbound Deny rule, not an inbound Allow rule"},
		{"wrong direction", "azurerm_network_security_rule", nsg + "/securityRules/in", armRule{Type: "outbound", NSG: nsg, Name: "in"}, "is an Inbound Allow rule, not an outbound Allow rule"},
		{"not a rule", "azapi_resource", nsg, armRule{NSG: nsg, Name: "in"}, "is not a security rule"},
		{"missing rule", "azapi_resource", nsg + "/securityRules/gone", armRule{NSG: nsg, Name: "gone"}, "does not exist in Azure"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mark := armMark()
			acctestresource.Test(t, acctestresource.TestCase{
				ProtoV6ProviderFactories: moveFactories(),
				TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_8_0)},
				Steps: []acctestresource.TestStep{
					{ConfigVariables: armVariables(), Config: armProviderConfig() + stubHCL(c.source, c.id)},
					{
						ConfigVariables: armVariables(), Config: armConfigOf(c.target) + movedHCL(c.source, c.target),
						ExpectError: errorText("Cannot move the security rule"),
					},
					{
						ConfigVariables: armVariables(), Config: armConfigOf(c.target) + movedHCL(c.source, c.target),
						ExpectError: errorText(c.want),
					},
					{
						// the source is still in state at its old address: an empty plan, not a create
						ConfigVariables: armVariables(), Config: armProviderConfig() + stubHCL(c.source, c.id),
						PlanOnly: true,
					},
				},
			})
			if w := acc.AzureNetwork.Journal.WritesSince(mark); len(w) > 0 {
				t.Errorf("writes: %v", w)
			}
		})
	}
}

// A moved rule that no Read has seen has no priority in state. A plan without refresh
// cannot read it and must say what to do. The step is plan-only, and plugin-testing
// plans a plan-only step with -refresh=false first.
func TestAccARMMovePlanWithoutRefresh(t *testing.T) {
	accPreCheck(t)
	nsg := newNSG(t)
	acc.AzureNetwork.Seed(nsg, seedRule("web", "Inbound", 120))
	id := nsg + "/securityRules/web"
	target := armRule{NSG: nsg}
	acctestresource.Test(t, acctestresource.TestCase{
		ProtoV6ProviderFactories: moveFactories(),
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_8_0)},
		Steps: []acctestresource.TestStep{
			{ConfigVariables: armVariables(), Config: armProviderConfig() + stubHCL("azapi_resource", id)},
			{
				ConfigVariables: armVariables(), Config: armConfigOf(target) + movedHCL("azapi_resource", target),
				PlanOnly:    true,
				ExpectError: errorText("The security rule's priority is not in state"),
			},
			{
				ConfigVariables: armVariables(), Config: armConfigOf(target) + movedHCL("azapi_resource", target),
				PlanOnly:    true,
				ExpectError: errorText("Run `terraform apply` once without `-refresh=false`"),
			},
			{
				ConfigVariables: armVariables(), Config: armConfigOf(target) + movedHCL("azapi_resource", target),
				Check: acctestresource.TestCheckResourceAttr(target.address(), "priority", "120"),
			},
		},
	})
}
