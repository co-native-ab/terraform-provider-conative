package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
)

// identityModifier is the plan modifier of an attribute that names the Azure object: a
// change in letter case only is no change (Azure compares names ignoring case), so the
// plan keeps the value in state and no request is sent; any other change replaces the
// resource.
//
// A value that is unknown at plan time is planned as an update in place, not a
// replacement. A replacement under create_before_destroy would create the new rule
// first, adopt the identical live rule when the value turns out the same, and then
// delete it with the old instance. When the value turns out different, Terraform plans
// the resource again during the apply, this modifier then asks for a replacement, and
// Terraform stops the apply because the planned action changed. Nothing is written, and
// the next plan, which knows the value, replaces the resource.
type identityModifier struct{}

func (identityModifier) Description(context.Context) string {
	return "a change in letter case only keeps the value in state; any other known change replaces the resource; " +
		"a value unknown at plan time updates in place"
}

func (m identityModifier) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (identityModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || req.PlanValue.IsNull() {
		return
	}
	if req.PlanValue.IsUnknown() {
		return
	}
	if req.PlanValue.ValueString() == req.StateValue.ValueString() {
		return
	}
	if strings.EqualFold(req.PlanValue.ValueString(), req.StateValue.ValueString()) {
		resp.PlanValue = req.StateValue
		return
	}
	resp.RequiresReplace = true
}
