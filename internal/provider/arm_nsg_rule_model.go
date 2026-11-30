package provider

import (
	"context"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

// armNSGRuleModel is the state of an NSG Allow rule resource.
type armNSGRuleModel struct {
	ID                                     types.String `tfsdk:"id"`
	NetworkSecurityGroupID                 types.String `tfsdk:"network_security_group_id"`
	Name                                   types.String `tfsdk:"name"`
	Priority                               types.Int64  `tfsdk:"priority"`
	Protocol                               types.String `tfsdk:"protocol"`
	Description                            types.String `tfsdk:"description"`
	SourcePortRange                        types.String `tfsdk:"source_port_range"`
	SourcePortRanges                       types.Set    `tfsdk:"source_port_ranges"`
	DestinationPortRange                   types.String `tfsdk:"destination_port_range"`
	DestinationPortRanges                  types.Set    `tfsdk:"destination_port_ranges"`
	SourceAddressPrefix                    types.String `tfsdk:"source_address_prefix"`
	SourceAddressPrefixes                  types.Set    `tfsdk:"source_address_prefixes"`
	SourceApplicationSecurityGroupIDs      types.Set    `tfsdk:"source_application_security_group_ids"`
	DestinationAddressPrefix               types.String `tfsdk:"destination_address_prefix"`
	DestinationAddressPrefixes             types.Set    `tfsdk:"destination_address_prefixes"`
	DestinationApplicationSecurityGroupIDs types.Set    `tfsdk:"destination_application_security_group_ids"`
	Timeouts                               types.Object `tfsdk:"timeouts"`
}

// emptyARMNSGRuleModel is a model with every attribute null.
func emptyARMNSGRuleModel() armNSGRuleModel {
	nullSet := types.SetNull(types.StringType)
	return armNSGRuleModel{
		ID: types.StringNull(), NetworkSecurityGroupID: types.StringNull(), Name: types.StringNull(),
		Priority: types.Int64Null(), Protocol: types.StringNull(), Description: types.StringNull(),
		SourcePortRange: types.StringNull(), SourcePortRanges: nullSet,
		DestinationPortRange: types.StringNull(), DestinationPortRanges: nullSet,
		SourceAddressPrefix: types.StringNull(), SourceAddressPrefixes: nullSet, SourceApplicationSecurityGroupIDs: nullSet,
		DestinationAddressPrefix: types.StringNull(), DestinationAddressPrefixes: nullSet, DestinationApplicationSecurityGroupIDs: nullSet,
		Timeouts: types.ObjectNull(armTimeoutAttrTypes),
	}
}

// armSortedStrings returns the known strings of a set in order.
func armSortedStrings(s types.Set) []string {
	out := setStrings(s)
	slices.Sort(out)
	return out
}

func refs(ids []string) []network.SubResource {
	if len(ids) == 0 {
		return nil
	}
	out := make([]network.SubResource, len(ids))
	for i, id := range ids {
		out[i] = network.SubResource{ID: id}
	}
	return out
}

// properties returns the rule properties the configuration sets. Direction, access and
// priority are left to the caller.
func (m armNSGRuleModel) properties() network.RuleProperties {
	return network.RuleProperties{
		Protocol:                             m.Protocol.ValueString(),
		Description:                          m.Description.ValueString(),
		SourcePortRange:                      m.SourcePortRange.ValueString(),
		SourcePortRanges:                     armSortedStrings(m.SourcePortRanges),
		DestinationPortRange:                 m.DestinationPortRange.ValueString(),
		DestinationPortRanges:                armSortedStrings(m.DestinationPortRanges),
		SourceAddressPrefix:                  m.SourceAddressPrefix.ValueString(),
		SourceAddressPrefixes:                armSortedStrings(m.SourceAddressPrefixes),
		DestinationAddressPrefix:             m.DestinationAddressPrefix.ValueString(),
		DestinationAddressPrefixes:           armSortedStrings(m.DestinationAddressPrefixes),
		SourceApplicationSecurityGroups:      refs(armSortedStrings(m.SourceApplicationSecurityGroupIDs)),
		DestinationApplicationSecurityGroups: refs(armSortedStrings(m.DestinationApplicationSecurityGroupIDs)),
	}
}

// sameSet reports whether a set holds exactly the values, optionally ignoring case.
func sameSet(ctx context.Context, prior types.Set, values []string, fold bool) bool {
	var have []string
	if d := prior.ElementsAs(ctx, &have, false); d.HasError() {
		return false
	}
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			if fold {
				s = strings.ToLower(s)
			}
			out[i] = s
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(have), norm(values))
}

func armStringSet(ctx context.Context, values []string, diags *diag.Diagnostics) types.Set {
	elems := make([]types.String, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	s, d := types.SetValueFrom(ctx, types.StringType, elems)
	diags.Append(d...)
	return s
}

// formField maps one side's live values onto a singular and a plural attribute. values
// are all the live values, liveOne the singular field Azure reported. The form follows
// the prior model: the singular when it was set and there is one value, the plural
// otherwise. Without a prior form (after import or a move) it follows Azure: the
// singular when Azure reported the singular field. When the live value equals the prior
// one (ignoring case if fold is set), the prior value is kept.
func formField(ctx context.Context, priorOne types.String, priorSet types.Set, liveOne string, values []string, fold bool, diags *diag.Diagnostics) (types.String, types.Set) {
	nullSet := types.SetNull(types.StringType)
	if len(values) == 0 {
		return types.StringNull(), nullSet
	}
	useSingle := len(values) == 1 && (!priorOne.IsNull() || (priorSet.IsNull() && liveOne != ""))
	if useSingle {
		if !priorOne.IsNull() && !priorOne.IsUnknown() && equalString(priorOne.ValueString(), values[0], fold) {
			return priorOne, nullSet
		}
		return types.StringValue(values[0]), nullSet
	}
	if !priorSet.IsNull() && !priorSet.IsUnknown() && sameSet(ctx, priorSet, values, fold) {
		return types.StringNull(), priorSet
	}
	return types.StringNull(), armStringSet(ctx, values, diags)
}

func equalString(a, b string, fold bool) bool {
	if fold {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// keepSet returns the prior set when it holds the live values (ignoring case), and the
// live values otherwise; null when there are none.
func keepSet(ctx context.Context, prior types.Set, values []string, diags *diag.Diagnostics) types.Set {
	if len(values) == 0 {
		return types.SetNull(types.StringType)
	}
	if !prior.IsNull() && !prior.IsUnknown() && sameSet(ctx, prior, values, true) {
		return prior
	}
	return armStringSet(ctx, values, diags)
}

// withLive returns the model with the priority and every match field taken from the
// live rule, in the form the model already uses, keeping prior values that equal the
// live ones as Azure compares them. Identity, ID and timeouts are kept.
func (m armNSGRuleModel) withLive(ctx context.Context, live network.Rule) (armNSGRuleModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	p := live.Properties
	b := nsgrule.BodyOf(p)
	out := m
	out.Priority = types.Int64Value(p.Priority)
	out.Protocol = types.StringValue(p.Protocol)
	if !m.Protocol.IsNull() && strings.EqualFold(m.Protocol.ValueString(), p.Protocol) {
		out.Protocol = m.Protocol
	}
	switch {
	case p.Description != "":
		out.Description = types.StringValue(p.Description)
	case m.Description.IsNull() || m.Description.ValueString() == "":
		out.Description = m.Description
	default:
		out.Description = types.StringNull()
	}
	out.SourcePortRange, out.SourcePortRanges = formField(ctx, m.SourcePortRange, m.SourcePortRanges, p.SourcePortRange, b.SourcePorts, false, &diags)
	out.DestinationPortRange, out.DestinationPortRanges = formField(ctx, m.DestinationPortRange, m.DestinationPortRanges, p.DestinationPortRange, b.DestinationPorts, false, &diags)
	out.SourceAddressPrefix, out.SourceAddressPrefixes = formField(ctx, m.SourceAddressPrefix, m.SourceAddressPrefixes, p.SourceAddressPrefix, b.SourcePrefixes, true, &diags)
	out.DestinationAddressPrefix, out.DestinationAddressPrefixes = formField(ctx, m.DestinationAddressPrefix, m.DestinationAddressPrefixes, p.DestinationAddressPrefix, b.DestinationPrefixes, true, &diags)
	out.SourceApplicationSecurityGroupIDs = keepSet(ctx, m.SourceApplicationSecurityGroupIDs, b.SourceASGs, &diags)
	out.DestinationApplicationSecurityGroupIDs = keepSet(ctx, m.DestinationApplicationSecurityGroupIDs, b.DestinationASGs, &diags)
	if out.Timeouts.IsNull() || out.Timeouts.IsUnknown() {
		out.Timeouts = types.ObjectNull(armTimeoutAttrTypes)
	}
	return out, diags
}
