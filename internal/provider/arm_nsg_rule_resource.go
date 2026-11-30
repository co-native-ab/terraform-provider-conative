package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

var (
	_ resource.Resource                     = (*armNSGRuleResource)(nil)
	_ resource.ResourceWithConfigure        = (*armNSGRuleResource)(nil)
	_ resource.ResourceWithImportState      = (*armNSGRuleResource)(nil)
	_ resource.ResourceWithMoveState        = (*armNSGRuleResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*armNSGRuleResource)(nil)
	_ resource.ResourceWithConfigValidators = (*armNSGRuleResource)(nil)
)

// NewARMNSGInboundAllowRuleResource returns the conative_arm_nsg_inbound_allow_rule resource.
func NewARMNSGInboundAllowRuleResource() resource.Resource {
	return &armNSGRuleResource{direction: nsgrule.Inbound}
}

// NewARMNSGOutboundAllowRuleResource returns the conative_arm_nsg_outbound_allow_rule resource.
func NewARMNSGOutboundAllowRuleResource() resource.Resource {
	return &armNSGRuleResource{direction: nsgrule.Outbound}
}

// armNSGRuleResource manages one Allow rule of its direction. Both resource types share
// it; only the direction differs.
type armNSGRuleResource struct {
	direction nsgrule.Direction
	data      any
}

func (r *armNSGRuleResource) typeName() string {
	return "conative_arm_nsg_" + r.direction.Lower() + "_allow_rule"
}

func (r *armNSGRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_arm_nsg_" + r.direction.Lower() + "_allow_rule"
}

func (r *armNSGRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	r.data = req.ProviderData
}

// Create summaries, one per kind of claim failure.
const (
	summaryClaim     = "Cannot claim a priority for the security rule"
	summaryRejected  = "Azure rejected the security rule"
	summaryNameTaken = "A security rule with this name already exists"
	summaryReadNSG   = "Cannot read the network security group"
	summaryCreate    = "Cannot create the security rule"
	summaryMove      = "Cannot move the security rule"
)

// createErrorSummary picks the summary of a failed create from the claim error's kind.
func createErrorSummary(err error) string {
	var ce *nsgrule.ClaimError
	if !errors.As(err, &ce) {
		return summaryCreate
	}
	switch ce.Kind {
	case nsgrule.KindPriority:
		return summaryClaim
	case nsgrule.KindRejected:
		return summaryRejected
	case nsgrule.KindNameTaken:
		return summaryNameTaken
	case nsgrule.KindReadNSG:
		return summaryReadNSG
	default:
		return summaryCreate
	}
}

func (r *armNSGRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan armNSGRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	access := requireARM(r.data, &resp.Diagnostics)
	if access == nil {
		return
	}
	props := plan.properties()
	ctx, cancel := context.WithTimeout(ctx, armTimeout(plan.Timeouts, "create"))
	defer cancel()
	claimer := &nsgrule.Claimer{Client: access.client, Direction: r.direction, Sleep: access.sleep, Jitter: access.jitter}
	nsgID, name := plan.NetworkSecurityGroupID.ValueString(), plan.Name.ValueString()
	priority, err := claimer.Claim(ctx, nsgID, name, props)
	if err != nil {
		resp.Diagnostics.AddError(createErrorSummary(err), err.Error())
		return
	}
	tflog.Debug(ctx, "claimed a priority for the security rule", map[string]any{"priority": priority})
	plan.ID = types.StringValue(nsgrule.RuleIDFor(nsgID, name))
	plan.Priority = types.Int64Value(priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// movedFromKey is the private state key a move sets, so that the next Read checks the
// live rule before the moved state is saved.
const movedFromKey = "moved_from"

func (r *armNSGRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state armNSGRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	moved, d := req.Private.GetKey(ctx, movedFromKey)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	access := requireARM(r.data, &resp.Diagnostics)
	if access == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, armTimeout(state.Timeouts, "read"))
	defer cancel()
	live, err := access.client.GetRule(ctx, state.ID.ValueString())
	if errors.Is(err, network.ErrNotFound) {
		if len(moved) > 0 {
			resp.Diagnostics.AddError(summaryMove, fmt.Sprintf("the security rule %s does not exist in Azure, so there "+
				"is nothing to move into %s; remove the moved block, or create the rule with this resource instead",
				state.ID.ValueString(), r.typeName()))
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the security rule", err.Error())
		return
	}
	if !nsgrule.IsAllow(live.Properties, r.direction) {
		if len(moved) > 0 {
			resp.Diagnostics.AddError(summaryMove, r.wrongKind(state.ID.ValueString(), live)+
				"; only "+r.direction.Lower()+" Allow rules can be moved into "+r.typeName())
			return
		}
		resp.Diagnostics.AddError(fmt.Sprintf("The security rule is no longer an %s Allow rule", r.direction.Lower()),
			r.wrongKind(state.ID.ValueString(), live)+"; it was changed outside Terraform. Change it back, or remove it from "+
				"the state and manage it another way")
		return
	}
	state, d = state.withLive(ctx, live)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	if len(moved) > 0 {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, movedFromKey, nil)...)
	}
}

func (r *armNSGRuleResource) wrongKind(id string, live network.Rule) string {
	return fmt.Sprintf("the security rule %s is an %s %s rule, not an %s Allow rule",
		id, live.Properties.Direction, live.Properties.Access, r.direction.Lower())
}

func (r *armNSGRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state armNSGRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !strings.EqualFold(plan.NetworkSecurityGroupID.ValueString(), state.NetworkSecurityGroupID.ValueString()) ||
		!strings.EqualFold(plan.Name.ValueString(), state.Name.ValueString()) {
		resp.Diagnostics.AddError("Cannot update the security rule", fmt.Sprintf(
			"the apply changes the rule %s to the name %q in the group %s, but an update cannot move a rule to "+
				"another name or group. Nothing was changed in Azure. Plan again: a plan that knows the name and "+
				"the group replaces the rule.",
			state.ID.ValueString(), plan.Name.ValueString(), plan.NetworkSecurityGroupID.ValueString()))
		return
	}
	access := requireARM(r.data, &resp.Diagnostics)
	if access == nil {
		return
	}
	props := plan.properties()
	props.Direction, props.Access, props.Priority = string(r.direction), "Allow", state.Priority.ValueInt64()
	ctx, cancel := context.WithTimeout(ctx, armTimeout(plan.Timeouts, "update"))
	defer cancel()
	id := state.ID.ValueString()
	err := nsgrule.RetryBusy(ctx, access.sleep, access.jitter, func() error { return access.client.PutRule(ctx, id, props) })
	if err != nil {
		resp.Diagnostics.AddError("Cannot update the security rule", err.Error())
		return
	}
	plan.ID, plan.Priority = state.ID, state.Priority
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *armNSGRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state armNSGRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	access := requireARM(r.data, &resp.Diagnostics)
	if access == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, armTimeout(state.Timeouts, "delete"))
	defer cancel()
	id := state.ID.ValueString()
	err := nsgrule.RetryBusy(ctx, access.sleep, access.jitter, func() error {
		_, err := access.client.DeleteRule(ctx, id, "")
		return err
	})
	if err != nil && !errors.Is(err, network.ErrNotFound) {
		resp.Diagnostics.AddError("Cannot delete the security rule", err.Error())
	}
}

func (r *armNSGRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, err := nsgrule.ParseRuleID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	access := requireARM(r.data, &resp.Diagnostics)
	if access == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, armTimeoutDefaults["read"])
	defer cancel()
	live, err := access.client.GetRule(ctx, id.Raw)
	if err != nil {
		resp.Diagnostics.AddError("Cannot import the security rule", err.Error())
		return
	}
	if !nsgrule.IsAllow(live.Properties, r.direction) {
		resp.Diagnostics.AddError("Cannot import the security rule", r.wrongKind(id.Raw, live)+
			"; only "+r.direction.Lower()+" Allow rules can be imported into "+r.typeName())
		return
	}
	r.setIdentity(ctx, &resp.State, id, &resp.Diagnostics)
}

// setIdentity sets id, network_security_group_id and name exactly as the ID spells them,
// and every other attribute to null.
func (r *armNSGRuleResource) setIdentity(ctx context.Context, state interface {
	Set(context.Context, any) diag.Diagnostics
}, id nsgrule.RuleID, diags *diag.Diagnostics) {
	m := emptyARMNSGRuleModel()
	m.ID, m.NetworkSecurityGroupID, m.Name = types.StringValue(id.Raw), types.StringValue(id.NSGID), types.StringValue(id.Name)
	diags.Append(state.Set(ctx, m)...)
}

// ModifyPlan stops a plan that keeps a resource whose priority is not in state. That
// happens only after a move whose state no Read has completed, which is the case when
// the plan runs with -refresh=false.
func (r *armNSGRuleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var priority types.Int64
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("priority"), &priority)...)
	if resp.Diagnostics.HasError() || !priority.IsNull() {
		return
	}
	resp.Diagnostics.AddError("The security rule's priority is not in state",
		"The rule was moved into "+r.typeName()+" and has not been read from Azure yet, so its priority is "+
			"unknown. Run `terraform apply` once without `-refresh=false`: the refresh reads the rule, and only an "+
			"apply saves the result in state.")
}
