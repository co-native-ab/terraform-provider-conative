package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// stringCheck adapts a plain validation function to a string attribute validator, so
// the rules stay in the pure core and the provider only wires them.
type stringCheck struct {
	description string
	check       func(string) error
}

func checkString(description string, check func(string) error) validator.String {
	return stringCheck{description: description, check: check}
}

func (v stringCheck) Description(context.Context) string         { return v.description }
func (v stringCheck) MarkdownDescription(context.Context) string { return v.description }

func (v stringCheck) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := v.check(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
	}
}

// setCheck validates every element of a set of strings with a plain function, and
// optionally requires at least one element.
type setCheck struct {
	description string
	check       func(string) error
	nonEmpty    bool
}

func checkStringSet(description string, nonEmpty bool, check func(string) error) validator.Set {
	return setCheck{description: description, check: check, nonEmpty: nonEmpty}
}

func (v setCheck) Description(context.Context) string         { return v.description }
func (v setCheck) MarkdownDescription(context.Context) string { return v.description }

func (v setCheck) ValidateSet(_ context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	elems := req.ConfigValue.Elements()
	if v.nonEmpty && len(elems) == 0 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", "must contain at least one entry")
	}
	for _, e := range elems {
		s, ok := e.(basetypes.StringValue)
		if !ok || s.IsNull() || s.IsUnknown() {
			continue
		}
		if err := v.check(s.ValueString()); err != nil {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", err.Error())
		}
	}
}

// atLeastOne requires an integer of at least one.
type atLeastOne struct{}

func (atLeastOne) Description(context.Context) string         { return "must be at least 1" }
func (atLeastOne) MarkdownDescription(context.Context) string { return "must be at least 1" }

func (atLeastOne) ValidateInt64(_ context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if req.ConfigValue.ValueInt64() < 1 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", "must be at least 1")
	}
}

// lengthBetween returns a check that a string has from min to max characters.
func lengthBetween(minLen, maxLen int) func(string) error {
	return func(s string) error {
		n := utf8.RuneCountInString(s)
		switch {
		case minLen == maxLen && n != minLen:
			return fmt.Errorf("must be %d characters, got %d", minLen, n)
		case n < minLen || n > maxLen:
			if minLen == 0 {
				return fmt.Errorf("must be at most %d characters, got %d", maxLen, n)
			}
			return fmt.Errorf("must be %d to %d characters, got %d", minLen, maxLen, n)
		}
		return nil
	}
}

// oneOf returns a check that a string is exactly one of the allowed values.
func oneOf(allowed ...string) func(string) error {
	return func(s string) error {
		if slices.Contains(allowed, s) {
			return nil
		}
		return fmt.Errorf("must be one of %s, got %q", strings.Join(allowed, ", "), s)
	}
}

// setSize requires a set to have from min to max elements (max 0 means no limit).
type setSize struct{ min, max int }

func (v setSize) Description(context.Context) string {
	switch {
	case v.max == 0 && v.min == 1:
		return "must contain at least 1 entry"
	case v.max == 0:
		return fmt.Sprintf("must contain at least %d entries", v.min)
	default:
		return fmt.Sprintf("must contain %d to %d entries", v.min, v.max)
	}
}

func (v setSize) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v setSize) ValidateSet(ctx context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if n := len(req.ConfigValue.Elements()); n < v.min || (v.max > 0 && n > v.max) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", fmt.Sprintf("%s, got %d", v.Description(ctx), n))
	}
}

// exactlyOneOf requires exactly one attribute of a group to be set in the configuration.
type exactlyOneOf []string

func (v exactlyOneOf) Description(context.Context) string {
	return "exactly one of " + strings.Join(v, ", ") + " must be set"
}

func (v exactlyOneOf) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v exactlyOneOf) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var set []string
	for _, name := range v {
		var value attr.Value
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &value)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if value.IsUnknown() {
			return
		}
		if !value.IsNull() {
			set = append(set, name)
		}
	}
	if len(set) == 1 {
		return
	}
	detail := fmt.Sprintf("Exactly one of %s must be set", strings.Join(v, ", "))
	if len(set) > 1 {
		detail += "; " + strings.Join(set, " and ") + " are set"
	}
	resp.Diagnostics.AddAttributeError(path.Root(v[0]), "Invalid attribute combination", detail+".")
}
