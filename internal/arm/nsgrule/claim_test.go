package nsgrule_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest"
	"github.com/co-native-ab/terraform-provider-conative/internal/acctest/azurenetworkfake"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

const token = "eyJ-a-claim-test-token"

type fixture struct {
	srv    *azurenetworkfake.Server
	client *network.Client
	certs  *acctest.Certs
	nsg    string
	// waits records the upper bound of every pause the claim asked for: one second
	// after a lost race, the growing limit of a backoff otherwise.
	mu    sync.Mutex
	waits []time.Duration
}

func start(t *testing.T) *fixture {
	t.Helper()
	certs, err := acctest.NewCerts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := azurenetworkfake.Start(certs.Server, token)
	t.Cleanup(srv.Close)
	c, err := network.New(srv.URL, token, certs.HTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	return &fixture{srv: srv, client: c, certs: certs, nsg: srv.AddNSG("00000000-0000-0000-0000-000000000000", "network", "shared")}
}

func (f *fixture) claimer(dir nsgrule.Direction) *nsgrule.Claimer {
	return &nsgrule.Claimer{
		Client: f.client, Direction: dir,
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
		Jitter: func(max time.Duration) time.Duration {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.waits = append(f.waits, max)
			return max
		},
	}
}

const superseded = "CanceledAndSupersededDueToAnotherOperation"

// lostReplyLeaves makes the next write apply and lose its answer, and the rule it
// wrote be in the state when the claim looks again.
func (f *fixture) lostReplyLeaves(state string) {
	f.srv.DropNextReply()
	f.client.SetSleep(func(ctx context.Context, _ time.Duration) error {
		f.srv.SetState(f.nsg+"/securityRules/web", state)
		return ctx.Err()
	})
}

// deadlineAfter is a pause that works n times and then reports the deadline.
func deadlineAfter(n int) func(context.Context, time.Duration) error {
	return func(context.Context, time.Duration) error {
		if n == 0 {
			return context.DeadlineExceeded
		}
		n--
		return nil
	}
}

func rule() network.RuleProperties {
	return network.RuleProperties{
		Protocol: "Tcp", SourcePortRange: "*", DestinationPortRange: "443",
		SourceAddressPrefix: "10.0.0.0/8", DestinationAddressPrefix: "*",
	}
}

// seeded is the fake's form of rule() as an Allow rule of the direction.
func seeded(name, dir string, priority int64) azurenetworkfake.Rule {
	return azurenetworkfake.Rule{
		Name: name, Direction: dir, Access: "Allow", Priority: priority,
		Properties: map[string]any{
			"protocol": "Tcp", "sourcePortRange": "*", "destinationPortRange": "443",
			"sourceAddressPrefix": "10.0.0.0/8", "destinationAddressPrefix": "*",
		},
	}
}

func (f *fixture) writes() []string {
	var out []string
	for _, e := range f.srv.Journal.WritesSince(0) {
		out = append(out, e.Method+" "+e.IfNoneMatch+e.IfMatch)
	}
	return out
}

func kindOf(t *testing.T, err error) nsgrule.Kind {
	t.Helper()
	var ce *nsgrule.ClaimError
	if !errors.As(err, &ce) {
		t.Fatalf("not a claim error: %v", err)
	}
	return ce.Kind
}

func TestClaimTakesLowestFreeAndSetsDirection(t *testing.T) {
	f := start(t)
	f.srv.Seed(f.nsg, seeded("a", "Inbound", 100))
	f.srv.Seed(f.nsg, seeded("b", "Inbound", 102))
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 101 {
		t.Fatalf("got %d, %v", p, err)
	}
	r, _ := f.srv.Rule(f.nsg + "/securityRules/web")
	if r.Priority != 101 || r.Direction != "Inbound" || r.Access != "Allow" {
		t.Errorf("rule %+v", r)
	}
	if w := f.writes(); len(w) != 1 || w[0] != "PUT *" {
		t.Errorf("writes %v", w)
	}
	for _, e := range f.srv.Journal.Since(0) {
		if e.Method == http.MethodGet && (e.IfNoneMatch != "" || e.IfMatch != "") {
			t.Errorf("%s carries a condition", e)
		}
	}
}

func TestClaimRetriesAConflictAfterAShortPause(t *testing.T) {
	f := start(t)
	f.srv.BeforePut(func() { f.srv.Seed(f.nsg, seeded("rival", "Inbound", 100)) })
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 101 {
		t.Fatalf("got %d, %v", p, err)
	}
	if len(f.waits) != 1 || f.waits[0] != time.Second {
		t.Errorf("pauses %v, want one of up to a second", f.waits)
	}
}

// A lost race does not count towards a limit of attempts.
func TestClaimLosesManyRacesWithoutGivingUp(t *testing.T) {
	f := start(t)
	const lost = 50
	n := 0
	var seedRival func()
	seedRival = func() {
		f.srv.Seed(f.nsg, seeded(fmt.Sprintf("rival%d", n), "Inbound", int64(100+n)))
		if n++; n < lost {
			f.srv.BeforePut(seedRival)
		}
	}
	f.srv.BeforePut(seedRival)
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100+lost {
		t.Fatalf("got %d, %v", p, err)
	}
	for _, w := range f.waits {
		if w != time.Second {
			t.Fatalf("the pause after a lost race grew: %v", f.waits)
		}
	}
}

func TestClaimConflictInAFailedOperationIsRetried(t *testing.T) {
	f := start(t)
	f.srv.FailOperation("SecurityRuleConflict")
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	if len(f.writes()) != 2 {
		t.Errorf("writes %v", f.writes())
	}
}

// A 412 to a write that was sent once says that someone else wrote a rule of the name.
// It is theirs even when it is identical.
func TestClaimLeavesAnIdenticalRuleSomeoneElseWrote(t *testing.T) {
	for name, seed := range map[string]func(f *fixture){
		"before the claim":                    func(f *fixture) { f.srv.Seed(f.nsg, seeded("web", "Inbound", 250)) },
		"between the read and the write":      func(f *fixture) { f.srv.BeforePut(func() { f.srv.Seed(f.nsg, seeded("web", "Inbound", 250)) }) },
		"before the claim, in a failed state": func(f *fixture) { r := seeded("web", "Inbound", 250); r.State = "Failed"; f.srv.Seed(f.nsg, r) },
		"before the claim, being deleted":     func(f *fixture) { r := seeded("web", "Inbound", 250); r.State = "Deleting"; f.srv.Seed(f.nsg, r) },
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			seed(f)
			_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
			if kindOf(t, err) != nsgrule.KindNameTaken || !strings.Contains(err.Error(), "this resource did not create it") {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(err.Error(), "may exist") {
				t.Errorf("the claim wrote nothing, but says its rule may exist: %v", err)
			}
			for _, w := range f.srv.Journal.WritesSince(0) {
				if w.Method != http.MethodPut || w.IfNoneMatch != "*" {
					t.Errorf("write %+v, want create-only writes at most", w)
				}
			}
			if r, ok := f.srv.Rule(f.nsg + "/securityRules/web"); !ok || r.Priority != 250 {
				t.Errorf("the other rule changed: %+v, %v", r, ok)
			}
		})
	}
}

func TestClaimBacksOffWhenBusyOrThrottled(t *testing.T) {
	for name, control := range map[string]func(*azurenetworkfake.Server){
		"busy":      (*azurenetworkfake.Server).Busy,
		"throttled": (*azurenetworkfake.Server).Throttle,
		"throttled read": func(s *azurenetworkfake.Server) {
			s.FailNext(http.MethodGet, http.StatusTooManyRequests, "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			control(f.srv)
			p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
			if err != nil || p != 100 {
				t.Fatalf("got %d, %v", p, err)
			}
			if len(f.waits) != 1 {
				t.Errorf("waits %v, want one backoff", f.waits)
			}
		})
	}
}

func TestClaimBackoffGrowsAndIsCapped(t *testing.T) {
	f := start(t)
	c := f.claimer(nsgrule.Inbound)
	c.Sleep = deadlineAfter(7)
	for range 8 {
		f.srv.FailNext(http.MethodGet, http.StatusTooManyRequests, "")
	}
	_, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority {
		t.Fatalf("got %v", err)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	if len(f.waits) != len(want) {
		t.Fatalf("waits %v", f.waits)
	}
	for i, w := range want {
		if f.waits[i] != w*time.Second {
			t.Errorf("wait %d is %v, want %v", i, f.waits[i], w*time.Second)
		}
	}
}

// The claim deletes a rule in the Failed state only when its own write left it.
func TestClaimDeletesTheFailedRuleItWroteThenCreates(t *testing.T) {
	f := start(t)
	f.srv.LeaveFailed(superseded)
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	w := f.srv.Journal.WritesSince(0)
	if len(w) != 3 || w[0].Method != http.MethodPut || w[1].Method != http.MethodDelete || w[1].IfMatch == "" ||
		w[2].Method != http.MethodPut || w[2].IfNoneMatch != "*" {
		t.Errorf("writes %+v, want the create, a conditional delete and the create again", w)
	}
	if r, _ := f.srv.Rule(f.nsg + "/securityRules/web"); r.State != "Succeeded" {
		t.Errorf("rule %+v", r)
	}
}

func TestClaimFailedRuleWithoutEtagDeletesNothing(t *testing.T) {
	f := start(t)
	f.srv.LeaveFailed(superseded)
	c := f.claimer(nsgrule.Inbound)
	// Azure always reports an etag; drop it on the way to the client.
	c.Client = withoutEtags(t, f)
	_, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !strings.Contains(err.Error(), "no etag") {
		t.Fatalf("got %v", err)
	}
	if w := f.writes(); len(w) != 1 || w[0] != "PUT *" {
		t.Errorf("writes %v, want the create only", w)
	}
}

func TestClaimBacksOffWhenTheConditionalDeleteLoses(t *testing.T) {
	f := start(t)
	f.srv.LeaveFailed(superseded)
	f.srv.FailNext(http.MethodDelete, http.StatusPreconditionFailed, "PreconditionFailed")
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	if len(f.waits) != 3 || f.waits[1] != 2*time.Second || f.waits[2] != 4*time.Second {
		t.Errorf("waits %v, want growing backoffs after the failed operation, the lost delete and the delete", f.waits)
	}
}

func TestClaimFailsWhenTheConditionalDeleteFails(t *testing.T) {
	f := start(t)
	f.srv.LeaveFailed(superseded)
	f.srv.FailNext(http.MethodDelete, http.StatusForbidden, "AuthorizationFailed")
	_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !strings.Contains(err.Error(), "AuthorizationFailed") {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "may exist in Azure all the same, as "+f.nsg+"/securityRules/web") {
		t.Errorf("the error does not say that the rule is left behind: %v", err)
	}
}

func TestClaimWaitsForATransitionalState(t *testing.T) {
	f := start(t)
	f.lostReplyLeaves("Updating")
	c := f.claimer(nsgrule.Inbound)
	c.Jitter = func(max time.Duration) time.Duration {
		// The first pause follows the 412 to the repeated write, the second waits for the rule.
		if f.waits = append(f.waits, max); len(f.waits) == 2 {
			f.srv.SetState(f.nsg+"/securityRules/web", "Succeeded")
		}
		return 0
	}
	p, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 || len(f.waits) != 2 {
		t.Fatalf("got %d, %v, waits %v", p, err, f.waits)
	}
	if w := f.writes(); len(w) != 2 {
		t.Errorf("writes %v, want the create and its repeat", w)
	}
}

func TestClaimWaitsForItsRuleUntilTheDeadline(t *testing.T) {
	f := start(t)
	f.lostReplyLeaves("Updating")
	c := f.claimer(nsgrule.Inbound)
	c.Sleep = deadlineAfter(40)
	_, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority || !strings.Contains(err.Error(), "ran out") || !strings.Contains(err.Error(), "Updating") {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "may exist in Azure all the same, as "+f.nsg+"/securityRules/web") {
		t.Errorf("the error does not say that the rule is left behind: %v", err)
	}
	if len(f.waits) != 41 {
		t.Errorf("%d pauses, want every one the deadline allowed", len(f.waits))
	}
}

func TestClaimReportsTheLastAzureErrorAtTheDeadline(t *testing.T) {
	f := start(t)
	c := f.claimer(nsgrule.Inbound)
	c.Sleep = func(context.Context, time.Duration) error { return context.DeadlineExceeded }
	f.srv.Busy()
	_, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority || !strings.Contains(err.Error(), "AnotherOperationInProgress") {
		t.Fatalf("got %v", err)
	}
	var ae *network.APIError
	if !errors.As(err, &ae) || ae.Code != "AnotherOperationInProgress" {
		t.Errorf("the last Azure error is not wrapped: %v", err)
	}
}

func TestClaimCutShortByTheDeadlineIsAPriorityFailure(t *testing.T) {
	f := start(t)
	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	_, err := f.claimer(nsgrule.Inbound).Claim(expired, f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority || !strings.Contains(err.Error(), "ran out") {
		t.Fatalf("got %v", err)
	}
	f2 := start(t)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	f2.srv.BeforePut(func() { <-ctx2.Done() })
	_, err = f2.claimer(nsgrule.Inbound).Claim(ctx2, f2.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "ran out") {
		t.Fatalf("cut write: %v", err)
	}
}

// A cancelled claim (Terraform was interrupted) is no failure to claim a priority: it
// does not say that the time ran out, and it is reported as a failed create.
func TestClaimCancelledIsNotAPriorityFailure(t *testing.T) {
	f := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := f.claimer(nsgrule.Inbound).Claim(ctx, f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "ran out") {
		t.Fatalf("cancelled before the read: %v", err)
	}
	f2 := start(t)
	ctx2, cancel2 := context.WithCancel(context.Background())
	f2.srv.BeforePut(cancel2)
	_, err = f2.claimer(nsgrule.Inbound).Claim(ctx2, f2.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "ran out") {
		t.Fatalf("cancelled during the write: %v", err)
	}
	f3 := start(t)
	ctx3, cancel3 := context.WithCancel(context.Background())
	c := f3.claimer(nsgrule.Inbound)
	c.Sleep = func(ctx context.Context, _ time.Duration) error { cancel3(); return ctx.Err() }
	f3.srv.Busy()
	_, err = c.Claim(ctx3, f3.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "ran out") ||
		!strings.Contains(err.Error(), "AnotherOperationInProgress") {
		t.Fatalf("cancelled during a back-off: %v", err)
	}
}

// failingPuts fails every PUT before it reaches the fake, as a broken connection does.
type failingPuts struct{ base http.RoundTripper }

func (f failingPuts) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPut {
		return nil, io.ErrUnexpectedEOF
	}
	return f.base.RoundTrip(r)
}

// A create write that got no answer from Azure was not rejected by Azure: it is a failed
// create, not a rejection.
func TestClaimTransportFailureOnCreateIsNotARejection(t *testing.T) {
	f := start(t)
	hc := f.certs.HTTPClient()
	hc.Transport = failingPuts{base: hc.Transport}
	client, err := network.New(f.srv.URL, token, hc)
	if err != nil {
		t.Fatal(err)
	}
	client.SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	c := f.claimer(nsgrule.Inbound)
	c.Client = client
	_, err = c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "may exist in Azure all the same, as "+f.nsg+"/securityRules/web") {
		t.Errorf("a write without an answer may have created the rule, and the error does not say so: %v", err)
	}
}

// A write that Azure accepted and whose operation can no longer be polled may have
// created the rule. The claim fails, and its error names the rule.
func TestClaimSaysTheRuleMayExistWhenItsOperationIsLost(t *testing.T) {
	f := start(t)
	f.srv.LoseOperation()
	_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindRejected || !strings.Contains(err.Error(), "poll of the operation") {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "may exist in Azure all the same, as "+f.nsg+"/securityRules/web") || !strings.Contains(err.Error(), "import it or delete it") {
		t.Errorf("the error does not say that the rule may exist and what to do: %v", err)
	}
	if _, ok := f.srv.Rule(f.nsg + "/securityRules/web"); !ok {
		t.Error("the fake did not keep the rule; the test does not show the case")
	}
}

// An answer to a write that was sent once leaves no rule behind, so the error does not
// send the user looking for one.
func TestClaimRejectedWriteLeavesNoRuleToLookFor(t *testing.T) {
	f := start(t)
	f.srv.FailNext(http.MethodPut, http.StatusBadRequest, "InvalidRequestFormat")
	_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindRejected || strings.Contains(err.Error(), "may exist") {
		t.Fatalf("got %v", err)
	}
}

func TestClaimBacksOffWhenUnavailableOrSuperseded(t *testing.T) {
	for name, control := range map[string]func(*azurenetworkfake.Server){
		"503 to the write": func(s *azurenetworkfake.Server) {
			s.FailNext(http.MethodPut, http.StatusServiceUnavailable, "ServiceUnavailable")
		},
		"503 to the read":      func(s *azurenetworkfake.Server) { s.FailNext(http.MethodGet, http.StatusServiceUnavailable, "") },
		"superseded operation": func(s *azurenetworkfake.Server) { s.FailOperation(superseded) },
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			control(f.srv)
			p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
			if err != nil || p != 100 {
				t.Fatalf("got %d, %v", p, err)
			}
			if len(f.waits) != 1 {
				t.Errorf("waits %v, want one backoff", f.waits)
			}
		})
	}
}

// Once the claim has deleted the rule its write left, a rule of the name that shows up
// is someone else's, even an identical one at the priority the claim wrote.
func TestClaimLeavesARuleWrittenAfterItDeletedItsOwn(t *testing.T) {
	f := start(t)
	f.srv.LeaveFailed(superseded)
	c := f.claimer(nsgrule.Inbound)
	deleted := false
	c.Sleep = func(ctx context.Context, _ time.Duration) error {
		if _, ok := f.srv.Rule(f.nsg + "/securityRules/web"); !ok && !deleted {
			deleted = true
			f.srv.Seed(f.nsg, seeded("web", "Inbound", 100))
		}
		return ctx.Err()
	}
	_, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindNameTaken || !strings.Contains(err.Error(), "this resource did not create it") {
		t.Fatalf("got %v", err)
	}
	if !deleted {
		t.Fatal("the claim never paused after its delete; the test does not show the case")
	}
	if strings.Contains(err.Error(), "may exist") {
		t.Errorf("the claim deleted its rule, but says it may exist: %v", err)
	}
	if r, ok := f.srv.Rule(f.nsg + "/securityRules/web"); !ok || r.State == "Failed" {
		t.Errorf("the other rule changed: %+v, %v", r, ok)
	}
}

// A write that got no answer may have created the rule, at the priority it asked for.
// An identical rule at another priority is someone else's.
func TestClaimLeavesARuleAtAPriorityItDidNotWrite(t *testing.T) {
	f := start(t)
	hc := f.certs.HTTPClient()
	first := true
	hc.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPut && first {
			first = false
			f.srv.Seed(f.nsg, seeded("web", "Inbound", 250))
			return nil, io.ErrUnexpectedEOF
		}
		return f.certs.HTTPClient().Transport.RoundTrip(r)
	})
	client, err := network.New(f.srv.URL, token, hc)
	if err != nil {
		t.Fatal(err)
	}
	client.SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	c := f.claimer(nsgrule.Inbound)
	c.Client = client
	_, err = c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindNameTaken || !strings.Contains(err.Error(), "this resource did not create it") {
		t.Fatalf("got %v", err)
	}
	if r, ok := f.srv.Rule(f.nsg + "/securityRules/web"); !ok || r.Priority != 250 {
		t.Errorf("the other rule changed: %+v, %v", r, ok)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A server error can follow a write that Azure applied: the claim takes the rule it
// finds at the priority it wrote.
func TestClaimAdoptsItsRuleAfterAServerErrorToAnAppliedWrite(t *testing.T) {
	f := start(t)
	f.srv.BeforePut(func() {
		f.srv.Seed(f.nsg, seeded("web", "Inbound", 100))
		f.srv.FailNext(http.MethodPut, http.StatusServiceUnavailable, "ServiceUnavailable")
	})
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
}

// A superseded operation may still have created the rule: the claim takes it.
func TestClaimAdoptsItsRuleAfterASupersededOperation(t *testing.T) {
	f := start(t)
	f.srv.LeaveFailed(superseded)
	c := f.claimer(nsgrule.Inbound)
	c.Jitter = func(time.Duration) time.Duration {
		f.srv.SetState(f.nsg+"/securityRules/web", "Succeeded")
		return 0
	}
	p, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	if w := f.writes(); len(w) != 1 {
		t.Errorf("writes %v, want the create only", w)
	}
}

func TestClaimFailureKinds(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fixture)
		kind  nsgrule.Kind
		text  string
	}{
		{"read refused", func(f *fixture) { f.srv.FailNext(http.MethodGet, http.StatusForbidden, "AuthorizationFailed") }, nsgrule.KindReadNSG, "AuthorizationFailed"},
		{"rejected", func(f *fixture) { f.srv.FailNext(http.MethodPut, http.StatusBadRequest, "InvalidRequestFormat") }, nsgrule.KindRejected, "InvalidRequestFormat"},
		{"rejected by the operation", func(f *fixture) { f.srv.FailOperation("InternalServerError") }, nsgrule.KindRejected, "InternalServerError"},
		{"name taken", func(f *fixture) {
			r := seeded("WEB", "Inbound", 300)
			r.Properties["destinationPortRange"] = "80"
			f.srv.Seed(f.nsg, r)
		}, nsgrule.KindNameTaken, `a different rule named "WEB"`},
		{"deny", func(f *fixture) {
			r := seeded("block", "Inbound", 2000)
			r.Access = "Deny"
			f.srv.Seed(f.nsg, r)
		}, nsgrule.KindPriority, `Deny rule "block" at priority 2000`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := start(t)
			c.setup(f)
			_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
			if kindOf(t, err) != c.kind || !strings.Contains(err.Error(), c.text) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestClaimAdoptsAfterALostReply(t *testing.T) {
	f := start(t)
	f.srv.DropNextReply()
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	if n := len(f.srv.Rules(f.nsg)); n != 1 {
		t.Errorf("%d rules", n)
	}
}

func TestClaimConcurrentWritersPerDirection(t *testing.T) {
	for _, dir := range []nsgrule.Direction{nsgrule.Inbound, nsgrule.Outbound} {
		t.Run(string(dir), func(t *testing.T) {
			f := start(t)
			// a rule of the other direction at the first priority does not count
			other := "Outbound"
			if dir == nsgrule.Outbound {
				other = "Inbound"
			}
			f.srv.Seed(f.nsg, seeded("other", other, 100))
			const writers = 100
			var wg sync.WaitGroup
			var failed atomic.Int32
			got := make([]int64, writers)
			for i := range writers {
				wg.Go(func() {
					p, err := f.claimer(dir).Claim(context.Background(), f.nsg, fmt.Sprintf("w%02d", i), rule())
					if err != nil {
						failed.Add(1)
						t.Errorf("writer %d: %v", i, err)
					}
					got[i] = p
				})
			}
			wg.Wait()
			seen := map[int64]bool{}
			for _, p := range got {
				if p < 100 || p >= 100+writers || seen[p] {
					t.Errorf("priorities %v are not %d distinct values from 100", got, writers)
					break
				}
				seen[p] = true
			}
			if n := len(f.srv.Rules(f.nsg)); n != writers+1 {
				t.Errorf("%d rules in the group", n)
			}
		})
	}
}

func TestInboundAndOutboundShareAPriority(t *testing.T) {
	f := start(t)
	in, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "in", rule())
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.claimer(nsgrule.Outbound).Claim(context.Background(), f.nsg, "out", rule())
	if err != nil {
		t.Fatal(err)
	}
	if in != 100 || out != 100 {
		t.Errorf("inbound %d, outbound %d", in, out)
	}
	r, _ := f.srv.Rule(f.nsg + "/securityRules/out")
	if r.Direction != "Outbound" {
		t.Errorf("direction %q", r.Direction)
	}
}

func TestRetryBusy(t *testing.T) {
	var calls int
	var waits []time.Duration
	sleep := func(ctx context.Context, d time.Duration) error { waits = append(waits, d); return ctx.Err() }
	jitter := func(max time.Duration) time.Duration { return max }
	err := nsgrule.RetryBusy(context.Background(), sleep, jitter, func() error {
		calls++
		switch calls {
		case 1:
			return &network.APIError{Status: http.StatusTooManyRequests}
		case 2:
			return &network.APIError{Status: http.StatusConflict, Code: "AnotherOperationInProgress"}
		}
		return nil
	})
	if err != nil || calls != 3 || len(waits) != 2 || waits[0] != time.Second || waits[1] != 2*time.Second {
		t.Fatalf("err %v, calls %d, waits %v", err, calls, waits)
	}
	calls = 0
	other := &network.APIError{Status: http.StatusBadRequest, Code: "InvalidRequestFormat"}
	if err := nsgrule.RetryBusy(context.Background(), sleep, jitter, func() error { calls++; return other }); !errors.Is(err, other) || calls != 1 {
		t.Errorf("other error: %v after %d calls", err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = nsgrule.RetryBusy(ctx, sleep, jitter, func() error { return &network.APIError{Status: http.StatusTooManyRequests} })
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "429") {
		t.Errorf("deadline: %v", err)
	}
}

// An update or delete waits out a busy group until its timeout, however many attempts
// that takes; it does not stop after the attempts a claim is bounded by.
func TestRetryBusyRunsUntilTheDeadline(t *testing.T) {
	const busy = 40
	f := start(t)
	for range busy {
		f.srv.Busy()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var pauses int
	sleep := func(ctx context.Context, _ time.Duration) error { pauses++; return ctx.Err() }
	jitter := func(max time.Duration) time.Duration { return max }
	id := f.nsg + "/securityRules/web"
	p := rule()
	p.Direction, p.Access, p.Priority = "Inbound", "Allow", 100
	put := func() error { return f.client.PutRule(ctx, id, p) }
	err := nsgrule.RetryBusy(ctx, sleep, jitter, put)
	if err != nil || pauses != busy {
		t.Fatalf("err %v after %d pauses", err, pauses)
	}
	if _, ok := f.srv.Rule(id); !ok {
		t.Error("the rule was not written")
	}

	// the deadline still ends it
	for range busy {
		f.srv.Busy()
	}
	pauses = 0
	short := func(_ context.Context, _ time.Duration) error {
		pauses++
		if pauses == busy/2 {
			return context.DeadlineExceeded
		}
		return nil
	}
	err = nsgrule.RetryBusy(ctx, short, jitter, put)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "AnotherOperationInProgress") || pauses != busy/2 {
		t.Errorf("err %v after %d pauses", err, pauses)
	}
}

// When the deadline ends a request after a busy answer, the error still carries that
// answer, so the user sees what the wait was for.
func TestRetryBusyKeepsTheBusyAnswerWhenTheDeadlineEndsARequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	sleep := func(context.Context, time.Duration) error { return nil }
	jitter := func(max time.Duration) time.Duration { return max }
	calls := 0
	err := nsgrule.RetryBusy(ctx, sleep, jitter, func() error {
		calls++
		if calls == 1 {
			return &network.APIError{Status: http.StatusConflict, Code: "AnotherOperationInProgress"}
		}
		<-ctx.Done()
		return fmt.Errorf("cannot reach Azure Resource Manager: %w", ctx.Err())
	})
	var ae *network.APIError
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &ae) || ae.Code != "AnotherOperationInProgress" ||
		!strings.Contains(err.Error(), "AnotherOperationInProgress") {
		t.Fatalf("got %v", err)
	}
	// without a busy answer before it, the error is the request's own
	plain := errors.New("plain")
	if err := nsgrule.RetryBusy(ctx, sleep, jitter, func() error { return plain }); !errors.Is(err, plain) || err.Error() != "plain" {
		t.Errorf("got %v", err)
	}
}

// stripEtags removes the etags from group reads.
type stripEtags struct{ base http.RoundTripper }

func (s stripEtags) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(r)
	if err != nil || r.Method != http.MethodGet {
		return resp, err
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	body = regexp.MustCompile(`"etag":"(?:[^"\\]|\\.)*"`).ReplaceAll(body, []byte(`"etag":""`))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

func withoutEtags(t *testing.T, f *fixture) *network.Client {
	t.Helper()
	hc := f.certs.HTTPClient()
	hc.Transport = stripEtags{base: hc.Transport}
	c, err := network.New(f.srv.URL, token, hc)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A request the deadline cuts short ends the claim and still reports the last answer
// from Azure.
func TestClaimCutShortReportsTheLastAnswer(t *testing.T) {
	f := start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	c := f.claimer(nsgrule.Inbound)
	c.Sleep = func(context.Context, time.Duration) error { <-ctx.Done(); return nil }
	f.srv.Busy()
	_, err := c.Claim(ctx, f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "AnotherOperationInProgress") {
		t.Fatalf("got %v", err)
	}
}

// A pause that fails ends the claim, whether it backs off after an answer or waits for a
// transitional state.
func TestClaimEndsWhenAPauseFails(t *testing.T) {
	interrupted := errors.New("pause interrupted")
	for name, setup := range map[string]func(f *fixture){
		"back-off": func(f *fixture) { f.srv.Busy() },
		"wait":     func(f *fixture) { f.lostReplyLeaves("Updating") },
		"lost race": func(f *fixture) {
			f.srv.BeforePut(func() { f.srv.Seed(f.nsg, seeded("rival", "Inbound", 100)) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			setup(f)
			c := f.claimer(nsgrule.Inbound)
			c.Sleep = func(_ context.Context, d time.Duration) error {
				// The pause after the 412 to the repeated write passes; the next one fails.
				if name == "wait" && d == time.Second && len(f.waits) == 1 {
					return nil
				}
				return interrupted
			}
			_, err := c.Claim(context.Background(), f.nsg, "web", rule())
			if kindOf(t, err) != nsgrule.KindPriority || !errors.Is(err, interrupted) {
				t.Fatalf("got %v", err)
			}
			if w := f.writes(); name == "back-off" && len(w) != 1 {
				t.Errorf("writes after the failed pause: %v", w)
			}
		})
	}
}
