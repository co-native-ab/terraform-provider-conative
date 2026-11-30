package nsgrule

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

func apiErr(status int, code string) error {
	return &network.APIError{Status: status, Code: code, Message: "message text"}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		step  Step
		class Class
		kind  Kind
	}{
		{"conflict on create", apiErr(400, "SecurityRuleConflict"), StepCreate, RetryNow, 0},
		{"conflict in a failed operation", apiErr(0, "SecurityRuleConflict"), StepCreate, RetryNow, 0},
		{"conflict wrapped", fmt.Errorf("x: %w", apiErr(409, "SecurityRuleConflict")), StepCreate, RetryNow, 0},
		{"conflict on delete", apiErr(400, "SecurityRuleConflict"), StepDelete, RetryNow, 0},
		{"precondition on create", apiErr(412, "PreconditionFailed"), StepCreate, RetryNow, 0},
		{"precondition without code on create", apiErr(412, ""), StepCreate, RetryNow, 0},
		{"precondition on the conditional delete", apiErr(412, "PreconditionFailed"), StepDelete, Backoff, 0},
		{"precondition on read", apiErr(412, ""), StepReadNSG, Fail, KindReadNSG},
		{"throttled read", apiErr(429, ""), StepReadNSG, Backoff, 0},
		{"throttled create", apiErr(429, "TooManyRequests"), StepCreate, Backoff, 0},
		{"throttled delete", apiErr(429, ""), StepDelete, Backoff, 0},
		{"busy create", apiErr(409, "AnotherOperationInProgress"), StepCreate, Backoff, 0},
		{"busy delete", apiErr(409, "AnotherOperationInProgress"), StepDelete, Backoff, 0},
		{"busy in a failed operation", apiErr(0, "AnotherOperationInProgress"), StepCreate, Backoff, 0},
		{"deadline on read", fmt.Errorf("cannot reach: %w", context.DeadlineExceeded), StepReadNSG, Fail, KindPriority},
		{"deadline on create", context.DeadlineExceeded, StepCreate, Fail, KindPriority},
		{"cancelled on delete", context.Canceled, StepDelete, Fail, KindPriority},
		{"forbidden read", apiErr(403, "AuthorizationFailed"), StepReadNSG, Fail, KindReadNSG},
		{"missing group", apiErr(404, "ResourceNotFound"), StepReadNSG, Fail, KindReadNSG},
		{"rejected body", apiErr(400, "InvalidRequestFormat"), StepCreate, Fail, KindRejected},
		{"failed operation", apiErr(0, "InternalServerError"), StepCreate, Fail, KindRejected},
		{"transport error on create", io.ErrUnexpectedEOF, StepCreate, Fail, KindRejected},
		{"transport error on read", io.ErrUnexpectedEOF, StepReadNSG, Fail, KindReadNSG},
		{"other error on delete", apiErr(500, "InternalServerError"), StepDelete, Fail, KindOther},
		{"conflict text in a message is not a code", &network.APIError{Status: 400, Code: "BadRequest", Message: "SecurityRuleConflict AnotherOperationInProgress"}, StepCreate, Fail, KindRejected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, kind := Classify(c.err, c.step)
			if class != c.class {
				t.Fatalf("class = %v, want %v", class, c.class)
			}
			if class == Fail && kind != c.kind {
				t.Errorf("kind = %v, want %v", kind, c.kind)
			}
		})
	}
}

func TestIsBusy(t *testing.T) {
	for _, err := range []error{apiErr(429, ""), apiErr(409, "AnotherOperationInProgress"), apiErr(0, "AnotherOperationInProgress"), fmt.Errorf("w: %w", apiErr(429, ""))} {
		if !IsBusy(err) {
			t.Errorf("IsBusy(%v) = false", err)
		}
	}
	for _, err := range []error{nil, apiErr(409, "Conflict"), apiErr(400, "SecurityRuleConflict"), apiErr(500, ""), errors.New("x")} {
		if IsBusy(err) {
			t.Errorf("IsBusy(%v) = true", err)
		}
	}
}

func TestClaimErrorWraps(t *testing.T) {
	azure := apiErr(400, "InvalidRequestFormat")
	err := fmt.Errorf("outer: %w", &ClaimError{Kind: KindRejected, Err: azure})
	var ce *ClaimError
	if !errors.As(err, &ce) || ce.Kind != KindRejected {
		t.Fatalf("errors.As did not find the claim error: %v", err)
	}
	if ce.Error() != azure.Error() {
		t.Errorf("Error() = %q, want the wrapped text %q", ce.Error(), azure.Error())
	}
	var ae *network.APIError
	if !errors.As(err, &ae) || ae.Code != "InvalidRequestFormat" {
		t.Errorf("the Azure error is not reachable through the claim error")
	}
	if !errors.Is(err, azure) {
		t.Errorf("errors.Is does not reach the Azure error")
	}
}
