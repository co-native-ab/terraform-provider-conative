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
type identityModifier struct{}

func (identityModifier) Description(context.Context) string {
	return "a change in letter case only keeps the value in state; any other change replaces the resource"
}

func (m identityModifier) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (identityModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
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
