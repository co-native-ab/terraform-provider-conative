package nsgrule

import (
	"context"
	"errors"
	"net/http"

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
	// RetryNow reads the group again at once.
	RetryNow
	// Backoff waits, then reads the group again.
	Backoff
)

const (
	codeConflict = "SecurityRuleConflict"
	codeBusy     = "AnotherOperationInProgress"
)

// Classify decides what a claim does after a failed request, from the answer's status
// and error code only, never its message. For Fail it also returns the kind of failure.
func Classify(err error, step Step) (Class, Kind) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return Fail, KindPriority
	}
	var ae *network.APIError
	if errors.As(err, &ae) {
		switch {
		case ae.Code == codeConflict:
			return RetryNow, 0
		case ae.Status == http.StatusPreconditionFailed && step == StepCreate:
			return RetryNow, 0
		case ae.Status == http.StatusPreconditionFailed && step == StepDelete:
			return Backoff, 0
		case IsBusy(err):
			return Backoff, 0
		}
	}
	switch step {
	case StepReadNSG:
		return Fail, KindReadNSG
	case StepCreate:
		return Fail, KindRejected
	default:
		return Fail, KindOther
	}
}

// IsBusy reports whether Azure asked the caller to wait: 429, or another operation in
// progress on the group.
func IsBusy(err error) bool {
	var ae *network.APIError
	return errors.As(err, &ae) && (ae.Status == http.StatusTooManyRequests || ae.Code == codeBusy)
}
