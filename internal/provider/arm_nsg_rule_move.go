package provider

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

// armMoveSources are the resource types a rule can be moved from, by type name; the
// provider address does not matter.
var armMoveSources = []string{"azapi_resource", "azurerm_network_security_rule"}

// MoveState lets a `moved` block take over a rule managed as an azapi_resource or an
// azurerm_network_security_rule. Terraform runs it before the provider is configured, so
// it reads nothing from Azure: it takes the rule ID from the source state, sets the
// identity and marks the state, and the next Read checks the live rule.
func (r *armNSGRuleResource) MoveState(context.Context) []resource.StateMover {
	return []resource.StateMover{{StateMover: r.moveState}}
}

func (r *armNSGRuleResource) moveState(ctx context.Context, req resource.MoveStateRequest, resp *resource.MoveStateResponse) {
	accepted := false
	for _, t := range armMoveSources {
		if req.SourceTypeName == t {
			accepted = true
		}
	}
	if !accepted {
		resp.Diagnostics.AddError(summaryMove, fmt.Sprintf(
			"%s accepts moves from azapi_resource and azurerm_network_security_rule only, not from %s.",
			r.typeName(), req.SourceTypeName))
		return
	}
	if req.SourceRawState == nil || len(req.SourceRawState.JSON) == 0 {
		resp.Diagnostics.AddError(summaryMove, "the source "+req.SourceTypeName+" has no state to move")
		return
	}
	var source struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(req.SourceRawState.JSON, &source); err != nil {
		resp.Diagnostics.AddError(summaryMove, "the state of the source "+req.SourceTypeName+" cannot be read: "+err.Error())
		return
	}
	id, err := nsgrule.ParseRuleID(source.ID)
	if err != nil {
		resp.Diagnostics.AddError(summaryMove, "the source "+req.SourceTypeName+" is not a security rule: "+err.Error())
		return
	}
	r.setIdentity(ctx, &resp.TargetState, id, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	marker, _ := json.Marshal(req.SourceTypeName)
	resp.Diagnostics.Append(resp.TargetPrivate.SetKey(ctx, movedFromKey, marker)...)
}
