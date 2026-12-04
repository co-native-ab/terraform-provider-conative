package provider

import (
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// armTimeoutDefaults are the time limits of each operation when the timeouts block
// does not set them.
var armTimeoutDefaults = map[string]time.Duration{
	"create": 10 * time.Minute,
	"read":   5 * time.Minute,
	"update": 10 * time.Minute,
	"delete": 10 * time.Minute,
}

var armTimeoutAttrTypes = map[string]attr.Type{
	"create": types.StringType, "read": types.StringType, "update": types.StringType, "delete": types.StringType,
}

// armTimeoutsBlock is the timeouts block: one optional Go duration per operation.
func armTimeoutsBlock() schema.Block {
	attrs := map[string]schema.Attribute{}
	for op, d := range armTimeoutDefaults {
		attrs[op] = schema.StringAttribute{
			MarkdownDescription: fmt.Sprintf("How long %s may take, as a Go duration such as `15m`. Default `%s`.",
				armTimeoutSubject(op), formatMinutes(d)),
			Optional:   true,
			Validators: []validator.String{checkString("must be a positive duration such as 10m", validatePositiveDuration)},
		}
	}
	return schema.SingleNestedBlock{
		MarkdownDescription: "Time limits for the operations of this resource.",
		Attributes:          attrs,
	}
}

func armTimeoutSubject(op string) string {
	switch op {
	case "create":
		return "creating the rule, including every attempt to claim a priority,"
	case "read":
		return "reading the rule"
	case "update":
		return "updating the rule"
	default:
		return "deleting the rule"
	}
}

func formatMinutes(d time.Duration) string { return fmt.Sprintf("%dm", int(d.Minutes())) }

func validatePositiveDuration(s string) error {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fmt.Errorf("%q must be a positive duration such as 10m", s)
	}
	return nil
}

// armTimeout returns the time limit of an operation from the timeouts block, or the
// default when the block or the value is not set.
func armTimeout(obj types.Object, op string) time.Duration {
	if !obj.IsNull() && !obj.IsUnknown() {
		if v, ok := obj.Attributes()[op].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
			if d, err := time.ParseDuration(v.ValueString()); err == nil && d > 0 {
				return d
			}
		}
	}
	return armTimeoutDefaults[op]
}
