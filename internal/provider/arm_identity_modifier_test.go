package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestIdentityModifier(t *testing.T) {
	cases := []struct {
		name        string
		state, plan types.String
		want        types.String
		wantReplace bool
	}{
		{"create", types.StringNull(), types.StringValue("Web"), types.StringValue("Web"), false},
		{"unchanged", types.StringValue("Web"), types.StringValue("Web"), types.StringValue("Web"), false},
		{"case only", types.StringValue("/subscriptions/a/resourceGroups/RG"), types.StringValue("/subscriptions/a/resourcegroups/rg"), types.StringValue("/subscriptions/a/resourceGroups/RG"), false},
		{"real change", types.StringValue("web"), types.StringValue("api"), types.StringValue("api"), true},
		{"unknown updates in place", types.StringValue("web"), types.StringUnknown(), types.StringUnknown(), false},
		{"unknown on create", types.StringNull(), types.StringUnknown(), types.StringUnknown(), false},
		{"destroy", types.StringValue("web"), types.StringNull(), types.StringNull(), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := planmodifier.StringRequest{StateValue: c.state, PlanValue: c.plan, ConfigValue: c.plan}
			resp := &planmodifier.StringResponse{PlanValue: c.plan}
			identityModifier{}.PlanModifyString(context.Background(), req, resp)
			if !resp.PlanValue.Equal(c.want) || resp.RequiresReplace != c.wantReplace {
				t.Errorf("plan %v replace %v, want %v replace %v", resp.PlanValue, resp.RequiresReplace, c.want, c.wantReplace)
			}
		})
	}
}
