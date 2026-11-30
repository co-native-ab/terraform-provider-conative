package nsgrule

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

const (
	// DefaultMaxAttempts bounds the attempts of one claim.
	DefaultMaxAttempts = 30
	// maxBackoff caps the pause before a repeated attempt.
	maxBackoff = 30 * time.Second
)

// Claimer creates Allow rules of one direction at the lowest free priority.
type Claimer struct {
	Client    *network.Client
	Direction Direction
	// MaxAttempts bounds the attempts; zero means DefaultMaxAttempts.
	MaxAttempts int
	// Sleep waits for a duration or until the context is done.
	Sleep func(context.Context, time.Duration) error
	// Jitter returns a random duration below max.
	Jitter func(max time.Duration) time.Duration
}

// backoffLimit is the upper bound of the pause after attempt n (counted from 0):
// min(30s, 1s * 2^n).
func backoffLimit(n int) time.Duration {
	if n >= 5 {
		return maxBackoff
	}
	return min(maxBackoff, time.Second<<n)
}

func pause(ctx context.Context, sleep func(context.Context, time.Duration) error, jitter func(time.Duration) time.Duration, n int) error {
	return sleep(ctx, jitter(backoffLimit(n)))
}

// Claim creates the rule name in the group nsgID with the properties p at the lowest
// free priority of the claimer's direction, and returns that priority. The direction
// and access of p are set by the claimer. Each attempt reads the group afresh; see
// Decide for what an attempt does and Classify for how failed requests are handled.
// Every failure is a *ClaimError.
func (c *Claimer) Claim(ctx context.Context, nsgID, name string, p network.RuleProperties) (int64, error) {
	p.Direction, p.Access, p.ProvisioningState = string(c.Direction), "Allow", ""
	want := BodyOf(p)
	ruleID := RuleIDFor(nsgID, name)
	attempts := c.MaxAttempts
	if attempts <= 0 {
		attempts = DefaultMaxAttempts
	}

	var last error
	// retry reports, for a failed request, whether the loop goes on, after the pause the
	// class asks for; it returns the error that ends the claim otherwise.
	retry := func(n int, err error, step Step) error {
		class, kind := Classify(ctx, err, step)
		if kind == KindPriority {
			return c.ranOut(ctx, err, last)
		}
		last = err
		switch class {
		case RetryNow:
			return nil
		case Backoff:
			if serr := pause(ctx, c.Sleep, c.Jitter, n); serr != nil {
				return c.ranOut(ctx, serr, last)
			}
			return nil
		default:
			return &ClaimError{Kind: kind, Err: err}
		}
	}

	for n := range attempts {
		nsg, err := c.Client.GetNSG(ctx, nsgID)
		if err != nil {
			if stop := retry(n, err, StepReadNSG); stop != nil {
				return 0, stop
			}
			continue
		}
		act := Decide(nsg, name, want, c.Direction)
		switch act.Kind {
		case ActFail:
			return 0, act.Err
		case ActAdopt:
			return act.Priority, nil
		case ActWait:
			last = fmt.Errorf("the rule %q is in the %s state", name, act.State)
			if serr := pause(ctx, c.Sleep, c.Jitter, n); serr != nil {
				return 0, c.ranOut(ctx, serr, last)
			}
		case ActDeleteFailed:
			if _, err := c.Client.DeleteRule(ctx, ruleID, act.Etag); err != nil {
				if stop := retry(n, err, StepDelete); stop != nil {
					return 0, stop
				}
			}
		case ActCreate:
			p.Priority = act.Priority
			err := c.Client.CreateRule(ctx, ruleID, p)
			if err == nil {
				return act.Priority, nil
			}
			if stop := retry(n, err, StepCreate); stop != nil {
				return 0, stop
			}
		}
	}
	return 0, &ClaimError{Kind: KindPriority, Err: fmt.Errorf("no priority was claimed in %d attempts; the last answer was: %w", attempts, last)}
}

// ranOut is the error of a claim that the deadline or a cancellation ended. It names
// the cause and wraps the last answer from Azure, if there was one. A cancellation is
// KindOther: the time did not run out.
func (c *Claimer) ranOut(ctx context.Context, cause, last error) error {
	kind, what := KindPriority, "the time to claim a priority ran out"
	if cancelled(ctx, cause) {
		kind, what = KindOther, "the claim was cancelled"
	}
	if last == nil {
		return &ClaimError{Kind: kind, Err: fmt.Errorf("%s: %w", what, cause)}
	}
	return &ClaimError{Kind: kind, Err: fmt.Errorf("%s (%w); the last answer was: %w", what, cause, last)}
}

// cancelled reports whether a claim ended because ctx was cancelled rather than because
// its deadline passed. While ctx is live, the cause decides.
func cancelled(ctx context.Context, cause error) bool {
	if err := ctx.Err(); err != nil {
		return errors.Is(err, context.Canceled)
	}
	return errors.Is(cause, context.Canceled)
}

// RetryBusy runs op until it succeeds, fails with an error other than "busy" (429 or
// another operation in progress), or ctx is done: a busy group is waited out until the
// operation's timeout, however many runs that takes. It waits a jittered, growing pause
// between runs, as a claim does. When ctx ends the wait, during a pause or a run, the
// error wraps the last busy answer.
func RetryBusy(ctx context.Context, sleep func(context.Context, time.Duration) error, jitter func(time.Duration) time.Duration, op func() error) error {
	var busy error
	for n := 0; ; n++ {
		err := op()
		if err == nil {
			return nil
		}
		if !IsBusy(err) {
			if busy != nil && ctx.Err() != nil {
				return fmt.Errorf("%w; the last answer was: %w", err, busy)
			}
			return err
		}
		busy = err
		if serr := pause(ctx, sleep, jitter, n); serr != nil {
			return fmt.Errorf("%w; the last answer was: %w", serr, err)
		}
	}
}
