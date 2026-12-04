package nsgrule

import (
	"context"
	"errors"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

// Step is the request of a claim attempt that failed.
type Step int

const (
	// StepReadNSG is the read of the network security group.
	StepReadNSG Step = iota
	// StepCreate is the create-only write of the rule and its operation.
	StepCreate
	// StepDelete is the conditional delete of a same-name rule in the Failed state.
	StepDelete
)

// Class is what a claim does after a failed request.
type Class int

const (
	// Fail ends the claim.
	Fail Class = iota
	// RetryNow reads the group again after a short pause: the claim lost a race for a
	// priority or a name.
	RetryNow
	// Backoff waits, then reads the group again.
	Backoff
)

const (
	codeConflict   = "SecurityRuleConflict"
	codeBusy       = "AnotherOperationInProgress"
	codeSuperseded = "CanceledAndSupersededDueToAnotherOperation"

	// The HTTP statuses Classify reads, spelled out so that the package needs no
	// networking import.
	statusPreconditionFailed = 412
	statusTooManyRequests    = 429
	statusServiceUnavailable = 503
)

// Classify decides what a claim does after a failed request, from the answer's status
// and error code only, never its message. For Fail it also returns the kind of failure.
// A request ended by the claim's context (ctx) returns KindPriority: the claim ends as it
// does when the time runs out (see Claimer.Claim for a cancellation). A request that only
// its own timeout cut short also matches context.DeadlineExceeded, but while ctx is live
// it is a failed request like any other. A failed create is KindRejected only when Azure
// answered; a create that got no answer is KindOther.
func Classify(ctx context.Context, err error, step Step) (Class, Kind) {
	if ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
		return Fail, KindPriority
	}
	var ae *network.APIError
	if errors.As(err, &ae) {
		switch {
		case ae.Code == codeConflict:
			return RetryNow, 0
		case ae.Status == statusPreconditionFailed && step == StepCreate:
			return RetryNow, 0
		case ae.Status == statusPreconditionFailed && step == StepDelete:
			return Backoff, 0
		case IsBusy(err):
			return Backoff, 0
		}
	}
	switch step {
	case StepReadNSG:
		return Fail, KindReadNSG
	case StepCreate:
		if ae == nil {
			return Fail, KindOther
		}
		return Fail, KindRejected
	default:
		return Fail, KindOther
	}
}

// IsBusy reports whether the answer says to wait and send the request again: 429, 503,
// another operation in progress on the group, or an operation that another one
// cancelled and superseded.
func IsBusy(err error) bool {
	var ae *network.APIError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.Status == statusTooManyRequests || ae.Status == statusServiceUnavailable ||
		ae.Code == codeBusy || ae.Code == codeSuperseded
}
