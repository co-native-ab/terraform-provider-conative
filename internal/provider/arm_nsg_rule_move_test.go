package provider

import (
	"context"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

// countingTransport fails every request and counts them.
type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, http.ErrServerClosed
}

const (
	moveRuleID = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/Network/providers/Microsoft.Network/networkSecurityGroups/shared/securityRules/Web"
	moveNSGID  = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/Network/providers/Microsoft.Network/networkSecurityGroups/shared"

	// azapiState is the raw state of an azapi 2.x azapi_resource for a security rule.
	azapiState = `{
  "body": {"properties": {"access": "Allow", "direction": "Inbound", "priority": 210, "protocol": "Tcp",
    "sourcePortRange": "*", "destinationPortRange": "443", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*"}},
  "id": "` + moveRuleID + `",
  "identity": [],
  "ignore_casing": false,
  "ignore_missing_property": true,
  "ignore_null_property": false,
  "location": null,
  "locks": null,
  "name": "Web",
  "output": {"properties": {"provisioningState": "Succeeded"}},
  "parent_id": "` + moveNSGID + `",
  "replace_triggers_external_values": null,
  "replace_triggers_refs": null,
  "response_export_values": null,
  "retry": null,
  "schema_validation_enabled": true,
  "sensitive_body": null,
  "sensitive_body_version": null,
  "tags": null,
  "timeouts": null,
  "type": "Microsoft.Network/networkSecurityGroups/securityRules@2024-07-01"
}`

	// azurermState is the raw state of an azurerm_network_security_rule.
	azurermState = `{
  "access": "Allow", "description": "", "destination_address_prefix": "*", "destination_address_prefixes": [],
  "destination_application_security_group_ids": [], "destination_port_range": "443", "destination_port_ranges": [],
  "direction": "Inbound", "id": "` + moveRuleID + `", "name": "Web", "network_security_group_name": "shared",
  "priority": 210, "protocol": "Tcp", "resource_group_name": "Network", "source_address_prefix": "*",
  "source_address_prefixes": [], "source_application_security_group_ids": [], "source_port_range": "*",
  "source_port_ranges": [], "timeouts": null
}`
)

type moveResult struct {
	resp      *tfprotov6.MoveResourceStateResponse
	state     map[string]tftypes.Value
	transport *countingTransport
}

// move configures a provider with a token and an endpoint that counts requests, then
// asks it to move a resource of sourceType with the raw state into target.
func move(t *testing.T, target, sourceType, raw string) moveResult {
	t.Helper()
	transport := &countingTransport{}
	r, _ := moveWith(t, armEnv{resourceManagerURL: "https://management.azure.com", httpClient: &http.Client{Transport: transport}}, "a-token", target, sourceType, raw)
	r.transport = transport
	return r
}

// moveWith is move with a given endpoint and token; it also returns the server, for
// further calls.
func moveWith(t *testing.T, env armEnv, token, target, sourceType, raw string) (moveResult, tfprotov6.ProviderServer) {
	t.Helper()
	ctx := context.Background()
	p := &conativeProvider{version: "test", acmeEnv: productionACMEEnv(), armEnv: env}
	server, err := providerserver.NewProtocol6WithError(p)()
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// Terraform runs a move before the provider is configured; configuring first proves
	// the mover does not use the configuration either.
	ptype := schemas.Provider.ValueType().(tftypes.Object)
	cfg := map[string]tftypes.Value{}
	for name, typ := range ptype.AttributeTypes {
		cfg[name] = tftypes.NewValue(typ, nil)
	}
	armType := ptype.AttributeTypes["arm"]
	cfg["arm"] = tftypes.NewValue(armType, map[string]tftypes.Value{"access_token": tftypes.NewValue(tftypes.String, token)})
	dv, err := tfprotov6.NewDynamicValue(ptype, tftypes.NewValue(ptype, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := server.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &dv}); err != nil || len(r.Diagnostics) > 0 {
		t.Fatalf("configure: %v %v", err, r.Diagnostics)
	}
	resp, err := server.MoveResourceState(ctx, &tfprotov6.MoveResourceStateRequest{
		SourceProviderAddress: "registry.terraform.io/azure/azapi",
		SourceTypeName:        sourceType,
		SourceState:           &tfprotov6.RawState{JSON: []byte(raw)},
		TargetTypeName:        target,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := moveResult{resp: resp}
	if resp.TargetState != nil {
		typ := schemas.ResourceSchemas[target].ValueType()
		v, err := resp.TargetState.Unmarshal(typ)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.As(&out.state); err != nil {
			t.Fatal(err)
		}
	}
	return out, server
}

func str(t *testing.T, v tftypes.Value) string {
	t.Helper()
	var s string
	if err := v.As(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMoverTakesOnlyTheIdentity(t *testing.T) {
	for _, c := range []struct{ target, source, raw string }{
		{"conative_arm_nsg_inbound_allow_rule", "azapi_resource", azapiState},
		{"conative_arm_nsg_outbound_allow_rule", "azapi_resource", azapiState},
		{"conative_arm_nsg_inbound_allow_rule", "azurerm_network_security_rule", azurermState},
	} {
		t.Run(c.target+"/"+c.source, func(t *testing.T) {
			r := move(t, c.target, c.source, c.raw)
			if len(r.resp.Diagnostics) > 0 {
				t.Fatalf("diagnostics: %+v", r.resp.Diagnostics[0])
			}
			if str(t, r.state["id"]) != moveRuleID || str(t, r.state["network_security_group_id"]) != moveNSGID || str(t, r.state["name"]) != "Web" {
				t.Errorf("identity %v", r.state)
			}
			for name, v := range r.state {
				if name != "id" && name != "network_security_group_id" && name != "name" && !v.IsNull() {
					t.Errorf("%s = %v, want null", name, v)
				}
			}
			if !strings.Contains(string(r.resp.TargetPrivate), movedFromKey) {
				t.Errorf("private state %s has no move marker", r.resp.TargetPrivate)
			}
			if n := r.transport.n.Load(); n != 0 {
				t.Errorf("the mover sent %d requests", n)
			}
		})
	}
}

func TestMoverRefusals(t *testing.T) {
	for _, c := range []struct {
		name, source, raw string
		want              []string
	}{
		{"unknown type", "azurerm_network_security_group", azurermState, []string{"azapi_resource", "azurerm_network_security_rule", "not from azurerm_network_security_group"}},
		{"a group ID", "azapi_resource", `{"id": "` + moveNSGID + `"}`, []string{"is not a security rule"}},
		{"no ID", "azapi_resource", `{"name": "x"}`, []string{"is not a security rule"}},
		{"no state", "azapi_resource", ``, []string{"has no state"}},
		{"not JSON", "azurerm_network_security_rule", `{`, []string{"cannot be read"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := move(t, "conative_arm_nsg_inbound_allow_rule", c.source, c.raw)
			if len(r.resp.Diagnostics) != 1 || r.resp.Diagnostics[0].Summary != "Cannot move the security rule" {
				t.Fatalf("diagnostics %+v", r.resp.Diagnostics)
			}
			for _, w := range c.want {
				if !strings.Contains(r.resp.Diagnostics[0].Detail, w) {
					t.Errorf("detail %q lacks %q", r.resp.Diagnostics[0].Detail, w)
				}
			}
			if r.transport.n.Load() != 0 {
				t.Error("the mover sent a request")
			}
		})
	}
}

// After a move, the first Read checks the live rule: a missing rule or the wrong kind of
// rule fails with the move summary and keeps the marker; the right kind fills the state
// and clears it.
func TestReadAfterMove(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, dir, access, target, wantErr string
	}{
		{"missing", "", "", "conative_arm_nsg_inbound_allow_rule", "does not exist in Azure"},
		{"inbound allow", "Inbound", "Allow", "conative_arm_nsg_inbound_allow_rule", ""},
		{"outbound allow", "Outbound", "Allow", "conative_arm_nsg_outbound_allow_rule", ""},
		{"deny", "Inbound", "Deny", "conative_arm_nsg_inbound_allow_rule", "is an Inbound Deny rule, not an inbound Allow rule"},
		{"other direction", "Inbound", "Allow", "conative_arm_nsg_outbound_allow_rule", "is an Inbound Allow rule, not an outbound Allow rule"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRuleFixture(t, nsgrule.Inbound)
			if c.dir != "" {
				f.seed("web", c.dir, c.access, 4095)
			}
			id := f.nsg + "/securityRules/web"
			env := armEnv{resourceManagerURL: f.srv.URL, httpClient: f.httpClient}
			moved, server := moveWith(t, env, unitToken, c.target, "azapi_resource", `{"id": "`+id+`"}`)
			if len(moved.resp.Diagnostics) > 0 {
				t.Fatalf("move: %+v", moved.resp.Diagnostics[0])
			}
			resp, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
				TypeName: c.target, CurrentState: moved.resp.TargetState, Private: moved.resp.TargetPrivate,
			})
			if err != nil {
				t.Fatal(err)
			}
			if c.wantErr != "" {
				if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Summary != "Cannot move the security rule" ||
					!strings.Contains(resp.Diagnostics[0].Detail, c.wantErr) || !strings.Contains(resp.Diagnostics[0].Detail, id) {
					t.Fatalf("diagnostics %+v", resp.Diagnostics)
				}
				return
			}
			if len(resp.Diagnostics) > 0 {
				t.Fatalf("diagnostics %+v", resp.Diagnostics[0])
			}
			if strings.Contains(string(resp.Private), movedFromKey) {
				t.Errorf("the marker is still set: %s", resp.Private)
			}
			v, err := resp.NewState.Unmarshal(f.schema.Type().TerraformType(ctx))
			if err != nil {
				t.Fatal(err)
			}
			var state map[string]tftypes.Value
			if err := v.As(&state); err != nil {
				t.Fatal(err)
			}
			var priority big.Float
			if err := state["priority"].As(&priority); err != nil || priority.String() != "4095" {
				t.Errorf("priority %v %v", state["priority"], err)
			}
		})
	}
}
