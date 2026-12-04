package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

func liveRule(p network.RuleProperties) network.Rule {
	p.Direction, p.Access, p.ProvisioningState = "Inbound", "Allow", "Succeeded"
	if p.Priority == 0 {
		p.Priority = 140
	}
	if p.Protocol == "" {
		p.Protocol = "Tcp"
	}
	return network.Rule{Name: "web", Properties: p}
}

func TestPropertiesSendOnlyWhatIsSet(t *testing.T) {
	m := emptyARMNSGRuleModel()
	m.Protocol, m.SourcePortRange = types.StringValue("Udp"), types.StringValue("*")
	m.DestinationPortRanges = testSet([]string{"53", "5353"})
	m.SourceAddressPrefixes = testSet([]string{"10.1.0.0/16", "10.0.0.0/16"})
	m.DestinationApplicationSecurityGroupIDs = testSet([]string{"/asg/b", "/asg/a"})
	p := m.properties()
	if p.Protocol != "Udp" || p.SourcePortRange != "*" || p.SourcePortRanges != nil || p.DestinationPortRange != "" ||
		len(p.DestinationPortRanges) != 2 || p.SourceAddressPrefixes[0] != "10.0.0.0/16" || p.SourceAddressPrefix != "" ||
		p.DestinationAddressPrefix != "" || p.DestinationAddressPrefixes != nil || p.SourceApplicationSecurityGroups != nil ||
		len(p.DestinationApplicationSecurityGroups) != 2 || p.DestinationApplicationSecurityGroups[0].ID != "/asg/a" ||
		p.Description != "" || p.Priority != 0 || p.Direction != "" || p.Access != "" {
		t.Errorf("properties %+v", p)
	}
}

func TestWithLiveKeepsFormAndCase(t *testing.T) {
	ctx := context.Background()
	prior := emptyARMNSGRuleModel()
	prior.Protocol = types.StringValue("Tcp")
	prior.Description = types.StringValue("web")
	prior.SourcePortRange = types.StringValue("*")
	prior.DestinationPortRanges = testSet([]string{"443"})
	prior.SourceAddressPrefix = types.StringValue("VirtualNetwork")
	prior.DestinationAddressPrefixes = testSet([]string{"10.0.0.0/8", "Internet"})
	prior.SourceApplicationSecurityGroupIDs = types.SetNull(types.StringType)
	prior.DestinationApplicationSecurityGroupIDs = types.SetNull(types.StringType)

	live := liveRule(network.RuleProperties{
		Protocol: "TCP", Description: "web",
		SourcePortRanges:           []string{"*"},
		DestinationPortRange:       "443",
		SourceAddressPrefix:        "virtualnetwork",
		DestinationAddressPrefixes: []string{"internet", "10.0.0.0/8"},
	})
	got := prior.withLiveT(t, ctx, live)
	if got.Protocol.ValueString() != "Tcp" || got.Priority.ValueInt64() != 140 {
		t.Errorf("protocol %v priority %v", got.Protocol, got.Priority)
	}
	if got.SourcePortRange.ValueString() != "*" || !got.SourcePortRanges.IsNull() {
		t.Errorf("a singular in the configuration stays singular: %v %v", got.SourcePortRange, got.SourcePortRanges)
	}
	if !got.DestinationPortRange.IsNull() || !got.DestinationPortRanges.Equal(prior.DestinationPortRanges) {
		t.Errorf("a set in the configuration stays a set: %v %v", got.DestinationPortRange, got.DestinationPortRanges)
	}
	if got.SourceAddressPrefix.ValueString() != "VirtualNetwork" {
		t.Errorf("a prefix that differs in case only keeps the prior value: %v", got.SourceAddressPrefix)
	}
	if !got.DestinationAddressPrefixes.Equal(prior.DestinationAddressPrefixes) {
		t.Errorf("prefixes that differ in case only keep the prior set: %v", got.DestinationAddressPrefixes)
	}

	// Real drift shows.
	live.Properties.SourceAddressPrefix = "10.0.0.0/8"
	live.Properties.DestinationAddressPrefixes = []string{"Internet"}
	live.Properties.Protocol = "Udp"
	live.Properties.DestinationPortRange = "8443"
	got = prior.withLiveT(t, ctx, live)
	if got.SourceAddressPrefix.ValueString() != "10.0.0.0/8" || got.Protocol.ValueString() != "Udp" ||
		got.DestinationAddressPrefixes.Equal(prior.DestinationAddressPrefixes) || got.DestinationPortRanges.Equal(prior.DestinationPortRanges) {
		t.Errorf("drift: %+v", got)
	}
	// A singular in the configuration and several live values become the set.
	live.Properties.SourcePortRanges = []string{"80", "443"}
	got = prior.withLiveT(t, ctx, live)
	if !got.SourcePortRange.IsNull() || len(got.SourcePortRanges.Elements()) != 2 {
		t.Errorf("several values: %v %v", got.SourcePortRange, got.SourcePortRanges)
	}
}

func TestWithLiveAfterImportFollowsAzure(t *testing.T) {
	ctx := context.Background()
	live := liveRule(network.RuleProperties{
		SourcePortRange: "*", DestinationPortRanges: []string{"443"},
		SourceAddressPrefixes:                []string{"10.0.0.0/8"},
		DestinationApplicationSecurityGroups: []network.SubResource{{ID: "/ASG/Web"}},
	})
	got := emptyARMNSGRuleModel().withLiveT(t, ctx, live)
	if got.SourcePortRange.ValueString() != "*" || !got.SourcePortRanges.IsNull() {
		t.Errorf("source port %v %v", got.SourcePortRange, got.SourcePortRanges)
	}
	if !got.DestinationPortRange.IsNull() || len(got.DestinationPortRanges.Elements()) != 1 {
		t.Errorf("destination ports %v %v", got.DestinationPortRange, got.DestinationPortRanges)
	}
	if !got.SourceAddressPrefix.IsNull() || len(got.SourceAddressPrefixes.Elements()) != 1 {
		t.Errorf("source prefixes %v %v", got.SourceAddressPrefix, got.SourceAddressPrefixes)
	}
	if !got.DestinationAddressPrefix.IsNull() || !got.DestinationAddressPrefixes.IsNull() || !got.DestinationApplicationSecurityGroupIDs.Equal(testSet([]string{"/ASG/Web"})) {
		t.Errorf("destination ASGs %v", got.DestinationApplicationSecurityGroupIDs)
	}
	if !got.Description.IsNull() || !got.Timeouts.IsNull() {
		t.Errorf("description %v timeouts %v", got.Description, got.Timeouts)
	}

	// ASG IDs that differ in case only keep the prior set; other IDs replace it.
	prior := got
	prior.DestinationApplicationSecurityGroupIDs = testSet([]string{"/asg/web"})
	if g := prior.withLiveT(t, ctx, live); !g.DestinationApplicationSecurityGroupIDs.Equal(prior.DestinationApplicationSecurityGroupIDs) {
		t.Errorf("case-only ASG difference: %v", g.DestinationApplicationSecurityGroupIDs)
	}
	prior.SourceApplicationSecurityGroupIDs = testSet([]string{"/asg/x"})
	if g := prior.withLiveT(t, ctx, live); !g.SourceApplicationSecurityGroupIDs.IsNull() {
		t.Errorf("ASGs gone in Azure: %v", g.SourceApplicationSecurityGroupIDs)
	}
}

func TestWithLiveDescription(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		prior types.String
		live  string
		want  types.String
	}{
		{types.StringNull(), "", types.StringNull()},
		{types.StringValue(""), "", types.StringValue("")},
		{types.StringValue("web"), "", types.StringNull()},
		{types.StringNull(), "set outside", types.StringValue("set outside")},
		{types.StringValue("web"), "Web", types.StringValue("Web")},
	} {
		m := emptyARMNSGRuleModel()
		m.Description = c.prior
		got := m.withLiveT(t, ctx, liveRule(network.RuleProperties{Description: c.live, SourcePortRange: "*"}))
		if !got.Description.Equal(c.want) {
			t.Errorf("prior %v, live %q: got %v, want %v", c.prior, c.live, got.Description, c.want)
		}
	}
}

// validateConfig runs the schema validators and the resource's config validators.
func validateConfig(t *testing.T, set map[string]tftypes.Value) []string {
	t.Helper()
	ctx := context.Background()
	r := &armNSGRuleResource{direction: nsgrule.Inbound}
	var sr resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sr)
	typ := sr.Schema.Type().TerraformType(ctx).(tftypes.Object)
	vals := map[string]tftypes.Value{}
	for name, at := range typ.AttributeTypes {
		vals[name] = tftypes.NewValue(at, nil)
	}
	for k, v := range set {
		vals[k] = v
	}
	cfg := tfsdk.Config{Schema: sr.Schema, Raw: tftypes.NewValue(typ, vals)}
	var out []string
	for _, v := range r.ConfigValidators(ctx) {
		var resp resource.ValidateConfigResponse
		v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfg}, &resp)
		for _, d := range resp.Diagnostics.Errors() {
			out = append(out, d.Detail())
		}
	}
	return out
}

func str6(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }

func set6(vals ...string) tftypes.Value {
	var elems []tftypes.Value
	for _, v := range vals {
		elems = append(elems, str6(v))
	}
	return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, elems)
}

func TestExactlyOneOfGroups(t *testing.T) {
	valid := map[string]tftypes.Value{
		"source_port_range": str6("*"), "destination_port_ranges": set6("443"),
		"source_address_prefix": str6("*"), "destination_application_security_group_ids": set6("/asg"),
	}
	if errs := validateConfig(t, valid); len(errs) != 0 {
		t.Fatalf("valid configuration: %v", errs)
	}
	for name, edit := range map[string]func(map[string]tftypes.Value){
		"both port forms":        func(m map[string]tftypes.Value) { m["source_port_ranges"] = set6("80") },
		"no destination port":    func(m map[string]tftypes.Value) { delete(m, "destination_port_ranges") },
		"prefix and ASG":         func(m map[string]tftypes.Value) { m["source_application_security_group_ids"] = set6("/a") },
		"no destination address": func(m map[string]tftypes.Value) { delete(m, "destination_application_security_group_ids") },
		"three destination address": func(m map[string]tftypes.Value) {
			m["destination_address_prefix"] = str6("*")
			m["destination_address_prefixes"] = set6("*")
		},
	} {
		cfg := map[string]tftypes.Value{}
		for k, v := range valid {
			cfg[k] = v
		}
		edit(cfg)
		if errs := validateConfig(t, cfg); len(errs) != 1 {
			t.Errorf("%s: %v", name, errs)
		}
	}
	unknown := map[string]tftypes.Value{}
	for k, v := range valid {
		unknown[k] = v
	}
	unknown["source_port_ranges"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue)
	if errs := validateConfig(t, unknown); len(errs) != 0 {
		t.Errorf("an unknown value is decided at apply: %v", errs)
	}
}

func TestSimpleChecks(t *testing.T) {
	name := lengthBetween(1, 80)
	desc := lengthBetween(0, 140)
	for s, ok := range map[string]bool{"": false, "a": true, string(make([]byte, 80)): true, string(make([]byte, 81)): false, "İİİ": true} {
		if (name(s) == nil) != ok {
			t.Errorf("name of %d bytes: %v", len(s), name(s))
		}
	}
	if desc("") != nil || desc(string(make([]byte, 140))) != nil || desc(string(make([]byte, 141))) == nil {
		t.Error("description bounds")
	}
	proto := oneOf(armNSGRuleProtocols...)
	for _, p := range []string{"Tcp", "Udp", "Icmp", "Esp", "Ah", "*"} {
		if proto(p) != nil {
			t.Errorf("%s refused", p)
		}
	}
	for _, p := range []string{"tcp", "Any", ""} {
		if proto(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
	if validateNSGID(moveNSGID) != nil || validateNSGID(moveRuleID) == nil {
		t.Error("group ID check")
	}
}

func TestSetSize(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		v    setSize
		n    int
		fail bool
	}{
		{setSize{min: 1}, 0, true}, {setSize{min: 1}, 1, false}, {setSize{min: 1}, 50, false},
		{setSize{min: 1, max: 10}, 10, false}, {setSize{min: 1, max: 10}, 11, true}, {setSize{min: 1, max: 10}, 0, true},
	} {
		var elems []string
		for i := range c.n {
			elems = append(elems, string(rune('a'+i%26))+string(rune('a'+i/26)))
		}
		var resp validator.SetResponse
		c.v.ValidateSet(ctx, validator.SetRequest{ConfigValue: testSet(elems)}, &resp)
		if resp.Diagnostics.HasError() != c.fail {
			t.Errorf("%+v with %d: %v", c.v, c.n, resp.Diagnostics)
		}
	}
}

func testSet(values []string) types.Set {
	var d diag.Diagnostics
	s := armStringSet(context.Background(), values, &d)
	if d.HasError() {
		panic(d)
	}
	return s
}

func (m armNSGRuleModel) withLiveT(t *testing.T, ctx context.Context, live network.Rule) armNSGRuleModel {
	t.Helper()
	out, d := m.withLive(ctx, live)
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

func TestRuleNameIsValidatedInTheSchema(t *testing.T) {
	ctx := context.Background()
	var sr resource.SchemaResponse
	(&armNSGRuleResource{direction: nsgrule.Inbound}).Schema(ctx, resource.SchemaRequest{}, &sr)
	attr, ok := sr.Schema.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatal("name must be a string attribute")
	}
	for in, valid := range map[string]bool{
		"web": true, "allow-https_443.v2": true, "x/../y": false, "a b": false, "-web": false, "web-": false, "": false,
	} {
		var resp validator.StringResponse
		for _, v := range attr.Validators {
			v.ValidateString(ctx, validator.StringRequest{ConfigValue: types.StringValue(in)}, &resp)
		}
		if got := !resp.Diagnostics.HasError(); got != valid {
			t.Errorf("%q: valid = %v, want %v", in, got, valid)
		}
	}
}
