package nsgrule

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
		{"unavailable create", apiErr(503, "ServiceUnavailable"), StepCreate, Backoff, 0},
		{"unavailable read", apiErr(503, ""), StepReadNSG, Backoff, 0},
		{"unavailable delete", apiErr(503, ""), StepDelete, Backoff, 0},
		{"superseded operation", apiErr(0, "CanceledAndSupersededDueToAnotherOperation"), StepCreate, Backoff, 0},
		{"forbidden read", apiErr(403, "AuthorizationFailed"), StepReadNSG, Fail, KindReadNSG},
		{"missing group", apiErr(404, "ResourceNotFound"), StepReadNSG, Fail, KindReadNSG},
		{"rejected body", apiErr(400, "InvalidRequestFormat"), StepCreate, Fail, KindRejected},
		{"failed operation", apiErr(0, "InternalServerError"), StepCreate, Fail, KindRejected},
		{"transport error on create", io.ErrUnexpectedEOF, StepCreate, Fail, KindOther},
		{"transport error on read", io.ErrUnexpectedEOF, StepReadNSG, Fail, KindReadNSG},
		{"other error on delete", apiErr(500, "InternalServerError"), StepDelete, Fail, KindOther},
		{"conflict text in a message is not a code", &network.APIError{Status: 400, Code: "BadRequest", Message: "SecurityRuleConflict AnotherOperationInProgress"}, StepCreate, Fail, KindRejected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, kind := Classify(context.Background(), c.err, c.step)
			if class != c.class {
				t.Fatalf("class = %v, want %v", class, c.class)
			}
			if class == Fail && kind != c.kind {
				t.Errorf("kind = %v, want %v", kind, c.kind)
			}
		})
	}
}

// requestTimeout returns the error of a request that the HTTP client's own timeout cut
// short, while the caller's context is still live.
func requestTimeout(t *testing.T) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer srv.Close()
	hc := &http.Client{Timeout: 20 * time.Millisecond}
	resp, err := hc.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the request did not time out")
	}
	return err
}

// Only the end of the claim's own context is the claim's deadline. A request that the
// HTTP client's timeout cut short also matches context.DeadlineExceeded, but is a
// failed request like any other.
func TestClassifyDeadlineOnlyWhenTheContextIsDone(t *testing.T) {
	timeout := requestTimeout(t)
	if !errors.Is(timeout, context.DeadlineExceeded) {
		t.Fatalf("the client timeout %v does not match context.DeadlineExceeded; the test proves nothing", timeout)
	}
	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	cancelled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	live := context.Background()
	cases := []struct {
		name  string
		ctx   context.Context
		err   error
		step  Step
		class Class
		kind  Kind
	}{
		{"deadline on read", expired, fmt.Errorf("cannot reach: %w", context.DeadlineExceeded), StepReadNSG, Fail, KindPriority},
		{"deadline on create", expired, context.DeadlineExceeded, StepCreate, Fail, KindPriority},
		{"cancelled on delete", cancelled, context.Canceled, StepDelete, Fail, KindPriority},
		{"cancelled on create", cancelled, fmt.Errorf("cannot reach: %w", context.Canceled), StepCreate, Fail, KindPriority},
		{"request timeout on read", live, timeout, StepReadNSG, Fail, KindReadNSG},
		{"request timeout on create", live, fmt.Errorf("cannot reach: %w", timeout), StepCreate, Fail, KindOther},
		{"request timeout on delete", live, timeout, StepDelete, Fail, KindOther},
		{"an Azure answer after the deadline", expired, apiErr(400, "InvalidRequestFormat"), StepCreate, Fail, KindRejected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, kind := Classify(c.ctx, c.err, c.step)
			if class != c.class || kind != c.kind {
				t.Errorf("got %v %v, want %v %v", class, kind, c.class, c.kind)
			}
		})
	}
}

func TestIsBusy(t *testing.T) {
	for _, err := range []error{apiErr(429, ""), apiErr(409, "AnotherOperationInProgress"), apiErr(0, "AnotherOperationInProgress"), fmt.Errorf("w: %w", apiErr(429, "")),
		apiErr(503, ""), apiErr(0, "CanceledAndSupersededDueToAnotherOperation")} {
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
