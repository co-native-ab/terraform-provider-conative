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
	// waits records every backoff pause the claim asked for, before jitter.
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
		Client: f.client, Direction: dir, MaxAttempts: 30,
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
		Jitter: func(max time.Duration) time.Duration {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.waits = append(f.waits, max)
			return max
		},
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

func TestClaimRetriesAConflictAtOnce(t *testing.T) {
	f := start(t)
	f.srv.BeforePut(func() { f.srv.Seed(f.nsg, seeded("rival", "Inbound", 100)) })
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 101 {
		t.Fatalf("got %d, %v", p, err)
	}
	if len(f.waits) != 0 {
		t.Errorf("a conflict waited: %v", f.waits)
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

func TestClaimAdoptsAfterPreconditionFailed(t *testing.T) {
	f := start(t)
	// Someone writes the identical rule between the read and the write.
	f.srv.BeforePut(func() { f.srv.Seed(f.nsg, seeded("web", "Inbound", 250)) })
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 250 {
		t.Fatalf("got %d, %v", p, err)
	}
	if len(f.writes()) != 1 {
		t.Errorf("writes %v", f.writes())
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
	c.MaxAttempts = 8
	for range 8 {
		f.srv.Busy()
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

func TestClaimDeletesAFailedRuleThenCreates(t *testing.T) {
	f := start(t)
	r := seeded("web", "Inbound", 300)
	r.State = "Failed"
	f.srv.Seed(f.nsg, r)
	etag := f.srv.Etag(f.nsg)
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	w := f.srv.Journal.WritesSince(0)
	if len(w) != 2 || w[0].Method != http.MethodDelete || w[0].IfMatch != etag || w[1].Method != http.MethodPut || w[1].IfNoneMatch != "*" {
		t.Errorf("writes %+v", w)
	}
}

func TestClaimFailedRuleWithoutEtagDeletesNothing(t *testing.T) {
	f := start(t)
	r := seeded("web", "Inbound", 300)
	r.State = "Failed"
	f.srv.Seed(f.nsg, r)
	c := f.claimer(nsgrule.Inbound)
	// Azure always reports an etag; drop it on the way to the client.
	c.Client = withoutEtags(t, f)
	_, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !strings.Contains(err.Error(), "no etag") {
		t.Fatalf("got %v", err)
	}
	if len(f.writes()) != 0 {
		t.Errorf("writes %v", f.writes())
	}
}

func TestClaimBacksOffWhenTheConditionalDeleteLoses(t *testing.T) {
	f := start(t)
	r := seeded("web", "Inbound", 300)
	r.State = "Failed"
	f.srv.Seed(f.nsg, r)
	f.srv.FailNext(http.MethodDelete, http.StatusPreconditionFailed, "PreconditionFailed")
	p, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 100 {
		t.Fatalf("got %d, %v", p, err)
	}
	if len(f.waits) != 1 {
		t.Errorf("waits %v, want one backoff", f.waits)
	}
}

func TestClaimFailsWhenTheConditionalDeleteFails(t *testing.T) {
	f := start(t)
	r := seeded("web", "Inbound", 300)
	r.State = "Failed"
	f.srv.Seed(f.nsg, r)
	f.srv.FailNext(http.MethodDelete, http.StatusForbidden, "AuthorizationFailed")
	_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindOther || !strings.Contains(err.Error(), "AuthorizationFailed") {
		t.Fatalf("got %v", err)
	}
}

func TestClaimWaitsForATransitionalState(t *testing.T) {
	f := start(t)
	r := seeded("web", "Inbound", 300)
	r.State = "Updating"
	f.srv.Seed(f.nsg, r)
	c := f.claimer(nsgrule.Inbound)
	c.Jitter = func(max time.Duration) time.Duration {
		f.waits = append(f.waits, max)
		f.srv.SetState(f.nsg+"/securityRules/web", "Succeeded")
		return 0
	}
	p, err := c.Claim(context.Background(), f.nsg, "web", rule())
	if err != nil || p != 300 || len(f.waits) != 1 {
		t.Fatalf("got %d, %v, waits %v", p, err, f.waits)
	}
}

func TestClaimGivesUpAfterMaxAttempts(t *testing.T) {
	f := start(t)
	r := seeded("web", "Inbound", 300)
	r.State = "Updating"
	f.srv.Seed(f.nsg, r)
	_, err := f.claimer(nsgrule.Inbound).Claim(context.Background(), f.nsg, "web", rule())
	if kindOf(t, err) != nsgrule.KindPriority || !strings.Contains(err.Error(), "30 attempts") || !strings.Contains(err.Error(), "Updating") {
		t.Fatalf("got %v", err)
	}
	if len(f.waits) != 30 {
		t.Errorf("%d waits", len(f.waits))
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
			const writers = 24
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
					t.Errorf("priorities %v are not 24 distinct values from 100", got)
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
	const busy = nsgrule.DefaultMaxAttempts + 10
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
		"wait": func(f *fixture) {
			r := seeded("web", "Inbound", 300)
			r.State = "Updating"
			f.srv.Seed(f.nsg, r)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			setup(f)
			c := f.claimer(nsgrule.Inbound)
			c.Sleep = func(context.Context, time.Duration) error { return interrupted }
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
