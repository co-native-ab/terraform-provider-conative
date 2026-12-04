package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var armConfigType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{"access_token": tftypes.String}}

// armConfig is a provider configuration with only the arm settings; a nil token value
// leaves the block out.
func armConfig(t *testing.T, block bool, token tftypes.Value) provider.ConfigureRequest {
	t.Helper()
	resp := providerSchema(t)
	sqlType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"server": tftypes.String, "access_token": tftypes.String, "retry_timeout": tftypes.String,
	}}
	acmeType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"key_vault_access_token": tftypes.String, "resource_manager_access_token": tftypes.String,
		"dns_propagation_check": tftypes.Bool, "dns_propagation_timeout": tftypes.String,
	}}
	root := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"azuresql": sqlType, "acme": acmeType, "arm": armConfigType}}
	arm := tftypes.NewValue(armConfigType, nil)
	if block {
		arm = tftypes.NewValue(armConfigType, map[string]tftypes.Value{"access_token": token})
	}
	return provider.ConfigureRequest{Config: tfsdk.Config{Schema: resp.Schema, Raw: tftypes.NewValue(root, map[string]tftypes.Value{
		"azuresql": tftypes.NewValue(sqlType, nil), "acme": tftypes.NewValue(acmeType, nil), "arm": arm,
	})}}
}

func TestARMTokenIsSensitiveAndOptional(t *testing.T) {
	nested, ok := providerSchema(t).Schema.Attributes["arm"].(schema.SingleNestedAttribute)
	if !ok || !nested.Optional {
		t.Fatal("arm must be an optional single nested attribute: it is required only when used")
	}
	tok, ok := nested.Attributes["access_token"].(schema.StringAttribute)
	if !ok || !tok.Sensitive || !tok.Required {
		t.Error("arm.access_token must be required and sensitive")
	}
	if !strings.Contains(tok.Description, "https://management.azure.com/.default") || !strings.Contains(tok.Description, "never signs in") {
		t.Errorf("description: %q", tok.Description)
	}
}

func TestConfigureARM(t *testing.T) {
	null := tftypes.NewValue(tftypes.String, nil)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	cases := map[string]struct {
		req    provider.ConfigureRequest
		client bool
		reason string
	}{
		"no block":      {armConfig(t, false, null), false, "the arm block is not set"},
		"unknown token": {armConfig(t, true, unknown), false, "arm.access_token is not known until apply"},
		"empty token":   {armConfig(t, true, tftypes.NewValue(tftypes.String, "")), false, "arm.access_token is not set"},
		"token":         {armConfig(t, true, tftypes.NewValue(tftypes.String, "a-token")), true, ""},
	}
	for name, c := range cases {
		var resp provider.ConfigureResponse
		New("test")().Configure(context.Background(), c.req, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("%s: %v", name, resp.Diagnostics)
		}
		pd, _ := resp.ResourceData.(*providerData)
		if pd == nil || pd.arm == nil {
			t.Fatalf("%s: no arm access", name)
		}
		if (pd.arm.client != nil) != c.client || pd.arm.reason != c.reason {
			t.Errorf("%s: client %v, reason %q", name, pd.arm.client != nil, pd.arm.reason)
		}
		if pd.arm.sleep == nil || pd.arm.jitter == nil {
			t.Errorf("%s: no clock", name)
		}
	}
}

func TestRequireARMNamesTheMissingSetting(t *testing.T) {
	var diags diag.Diagnostics
	if a := requireARM(&providerData{arm: &armAccess{reason: "the arm block is not set"}}, &diags); a != nil || !diags.HasError() {
		t.Fatal("missing settings must fail")
	}
	d := diags.Errors()[0]
	if d.Summary() != "Missing Azure Resource Manager access token" || !strings.Contains(d.Detail(), "arm.access_token") ||
		!strings.Contains(d.Detail(), "the arm block is not set") {
		t.Errorf("%s: %s", d.Summary(), d.Detail())
	}
	diags = nil
	if a := requireARM(nil, &diags); a != nil || !diags.HasError() {
		t.Error("no provider data must fail closed")
	}
}

func TestNewUsesTheProductionResourceManager(t *testing.T) {
	p, ok := New("test")().(*conativeProvider)
	if !ok {
		t.Fatal("unexpected provider type")
	}
	if p.armEnv.resourceManagerURL != "https://management.azure.com" || p.armEnv.httpClient != nil {
		t.Errorf("%+v", p.armEnv)
	}
	for i := range 100 {
		if j := fullJitter(10); j < 0 || j >= 10 {
			t.Fatalf("jitter %d: %v", i, j)
		}
	}
	if fullJitter(0) != 0 {
		t.Error("jitter of zero")
	}
}
