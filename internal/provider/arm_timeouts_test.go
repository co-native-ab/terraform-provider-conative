package provider

import (
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func timeoutsObject(t *testing.T, values map[string]string) types.Object {
	t.Helper()
	attrs := map[string]attr.Value{}
	for k := range armTimeoutAttrTypes {
		attrs[k] = types.StringNull()
		if v, ok := values[k]; ok {
			attrs[k] = types.StringValue(v)
		}
	}
	obj, diags := types.ObjectValue(armTimeoutAttrTypes, attrs)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return obj
}

func TestARMTimeouts(t *testing.T) {
	null := types.ObjectNull(armTimeoutAttrTypes)
	want := map[string]time.Duration{"create": 10 * time.Minute, "read": 5 * time.Minute, "update": 10 * time.Minute, "delete": 10 * time.Minute}
	for op, d := range want {
		if got := armTimeout(null, op); got != d {
			t.Errorf("default %s = %v, want %v", op, got, d)
		}
		if got := armTimeout(timeoutsObject(t, nil), op); got != d {
			t.Errorf("unset %s = %v, want %v", op, got, d)
		}
	}
	set := timeoutsObject(t, map[string]string{"create": "15m", "read": "90s", "update": "1h", "delete": "2m"})
	for op, d := range map[string]time.Duration{"create": 15 * time.Minute, "read": 90 * time.Second, "update": time.Hour, "delete": 2 * time.Minute} {
		if got := armTimeout(set, op); got != d {
			t.Errorf("%s = %v, want %v", op, got, d)
		}
	}
	for _, s := range []string{"0s", "-1m", "ten minutes", ""} {
		if validatePositiveDuration(s) == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if validatePositiveDuration("1ms") != nil {
		t.Error("1ms refused")
	}
}
