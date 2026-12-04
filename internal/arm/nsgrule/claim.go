package nsgrule

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

const (
	// maxBackoff caps the pause before a repeated attempt.
	maxBackoff = 30 * time.Second
	// racePause is the upper bound of the pause after a lost race for a priority or a
	// name. It stays short and does not grow: of n claims racing for one group, one
	// wins each round, so the last needs n rounds.
	racePause = time.Second
)

// Claimer creates Allow rules of one direction at the lowest free priority.
type Claimer struct {
	Client    *network.Client
	Direction Direction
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
// Attempts go on until ctx is done, so ctx carries the time limit of the claim.
// Every failure is a *ClaimError.
func (c *Claimer) Claim(ctx context.Context, nsgID, name string, p network.RuleProperties) (int64, error) {
	p.Direction, p.Access, p.ProvisioningState = string(c.Direction), "Allow", ""
	want := BodyOf(p)
	ruleID := RuleIDFor(nsgID, name)

	var last error
	// wrote holds the priorities of the writes of this claim that may have created the
	// rule. It is emptied when the claim deletes that rule.
	wrote := Written{}
	// backoffs counts the growing pauses so far.
	backoffs := 0
	// left adds, to the error that ends a claim after such a write, that the rule may exist.
	left := func(err error) error {
		var ce *ClaimError
		if len(wrote) == 0 || !errors.As(err, &ce) {
			return err
		}
		return &ClaimError{Kind: ce.Kind, Err: fmt.Errorf(
			"%w. The rule may exist in Azure all the same, as %s. Check it; if it exists, import it or delete it before "+
				"the next apply, which does not adopt it", ce.Err, ruleID)}
	}
	backoff := func() error {
		serr := pause(ctx, c.Sleep, c.Jitter, backoffs)
		backoffs++
		if serr != nil {
			return left(c.ranOut(ctx, serr, last))
		}
		return nil
	}
	// retry reports, for a failed request, whether the loop goes on, after the pause the
	// class asks for; it returns the error that ends the claim otherwise.
	retry := func(err error, step Step) error {
		class, kind := Classify(ctx, err, step)
		if kind == KindPriority {
			return left(c.ranOut(ctx, err, last))
		}
		last = err
		switch class {
		case RetryNow:
			if serr := c.Sleep(ctx, c.Jitter(racePause)); serr != nil {
				return left(c.ranOut(ctx, serr, last))
			}
			return nil
		case Backoff:
			return backoff()
		default:
			return left(&ClaimError{Kind: kind, Err: err})
		}
	}

	for {
		nsg, err := c.Client.GetNSG(ctx, nsgID)
		if err != nil {
			if stop := retry(err, StepReadNSG); stop != nil {
				return 0, stop
			}
			continue
		}
		act := Decide(nsg, name, want, c.Direction, wrote)
		switch act.Kind {
		case ActFail:
			return 0, act.Err
		case ActAdopt:
			return act.Priority, nil
		case ActWait:
			last = fmt.Errorf("the rule %q is in the %s state", name, act.State)
			if stop := backoff(); stop != nil {
				return 0, stop
			}
		case ActDeleteFailed:
			if _, err := c.Client.DeleteRule(ctx, ruleID, act.Etag); err != nil {
				if stop := retry(err, StepDelete); stop != nil {
					return 0, stop
				}
				continue
			}
			// The rule this claim wrote is gone: a rule of the name that shows up now is
			// someone else's. The pause gives a read that lags behind the delete time.
			clear(wrote)
			if stop := backoff(); stop != nil {
				return 0, stop
			}
		case ActCreate:
			p.Priority = act.Priority
			mayExist, err := c.Client.CreateRule(ctx, ruleID, p)
			if err == nil {
				return act.Priority, nil
			}
			if mayExist {
				wrote[act.Priority] = true
			}
			if stop := retry(err, StepCreate); stop != nil {
				return 0, stop
			}
		}
	}
}

// ranOut is the error of a claim that the deadline or a cancellation ended. It names
// the cause and wraps the last answer from Azure, if there was one. A cancellation of
// ctx is KindOther: the time did not run out.
func (c *Claimer) ranOut(ctx context.Context, cause, last error) error {
	kind, what := KindPriority, "the time to claim a priority ran out"
	if errors.Is(ctx.Err(), context.Canceled) {
		kind, what = KindOther, "the claim was cancelled"
	}
	if last == nil {
		return &ClaimError{Kind: kind, Err: fmt.Errorf("%s: %w", what, cause)}
	}
	return &ClaimError{Kind: kind, Err: fmt.Errorf("%s (%w); the last answer was: %w", what, cause, last)}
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
