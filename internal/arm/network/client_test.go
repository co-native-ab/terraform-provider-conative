package network_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflogtest"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest"
	"github.com/co-native-ab/terraform-provider-conative/internal/acctest/azurenetworkfake"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

const token = "eyJ-a-network-client-test-token"

// rewriter lets a test change an answer before the client sees it, and records the hosts
// and URLs requests went to.
type rewriter struct {
	base    http.RoundTripper
	mu      sync.Mutex
	hosts   []string
	urls    []string
	rewrite func(*http.Response)
}

func (rw *rewriter) RoundTrip(r *http.Request) (*http.Response, error) {
	rw.mu.Lock()
	rw.hosts = append(rw.hosts, r.URL.Host)
	rw.urls = append(rw.urls, r.URL.String())
	f := rw.rewrite
	rw.mu.Unlock()
	resp, err := rw.base.RoundTrip(r)
	if err == nil && f != nil {
		f(resp)
	}
	return resp, err
}

type sleeps struct {
	mu  sync.Mutex
	all []time.Duration
}

func (s *sleeps) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.all = append(s.all, d)
	s.mu.Unlock()
	return ctx.Err()
}

type fixture struct {
	srv    *azurenetworkfake.Server
	client *network.Client
	rw     *rewriter
	sleeps *sleeps
	nsg    string
}

func start(t *testing.T) fixture {
	t.Helper()
	certs, err := acctest.NewCerts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := azurenetworkfake.Start(certs.Server, token)
	t.Cleanup(srv.Close)
	hc := certs.HTTPClient()
	rw := &rewriter{base: hc.Transport}
	hc.Transport = rw
	c, err := network.New(srv.URL, token, hc)
	if err != nil {
		t.Fatal(err)
	}
	s := &sleeps{}
	c.SetSleep(s.sleep)
	return fixture{srv: srv, client: c, rw: rw, sleeps: s, nsg: srv.AddNSG("00000000-0000-0000-0000-000000000000", "network", "shared")}
}

// createRule is CreateRule for the tests that look at the error only.
func createRule(c *network.Client, ctx context.Context, ruleID string, p network.RuleProperties) error { //nolint:revive // the client first, as in the call it replaces
	_, err := c.CreateRule(ctx, ruleID, p)
	return err
}

func props(priority int64) network.RuleProperties {
	return network.RuleProperties{
		Priority: priority, Direction: "Inbound", Access: "Allow", Protocol: "Tcp",
		SourcePortRange: "*", DestinationPortRanges: []string{"443", "8443"}, SourceAddressPrefix: "10.0.0.0/8",
		DestinationApplicationSecurityGroups: []network.SubResource{{ID: "/subscriptions/x/resourceGroups/y/providers/Microsoft.Network/applicationSecurityGroups/web"}},
	}
}

func TestNewRefusesPlainHTTP(t *testing.T) {
	for _, u := range []string{"http://management.azure.com", "management.azure.com", "https://", ""} {
		if _, err := network.New(u, token, nil); err == nil {
			t.Errorf("New(%q) succeeded", u)
		}
	}
}

func TestRequestsCarryVersionAndOnlyTheirConditions(t *testing.T) {
	f := start(t)
	ctx := context.Background()
	// Every write's operation URL gets an opaque query value, so that a poll proves it
	// follows the URL exactly as Azure gave it.
	var announced []string
	f.rw.rewrite = func(r *http.Response) {
		for _, h := range []string{"Azure-AsyncOperation", "Location"} {
			if v := r.Header.Get(h); v != "" {
				r.Header.Set(h, v+"&opaque=a%2Fb")
			}
		}
		if v := r.Header.Get("Azure-AsyncOperation"); v != "" {
			announced = append(announced, v)
		} else if v := r.Header.Get("Location"); v != "" {
			announced = append(announced, v)
		}
	}
	rule := f.nsg + "/securityRules/web"
	if err := createRule(f.client, ctx, rule, props(100)); err != nil {
		t.Fatal(err)
	}
	got, err := f.client.GetRule(ctx, rule)
	if err != nil {
		t.Fatal(err)
	}
	if got.Properties.Priority != 100 || got.Properties.ProvisioningState != "Succeeded" || got.Etag == "" ||
		len(got.Properties.DestinationPortRanges) != 2 || len(got.Properties.DestinationApplicationSecurityGroups) != 1 {
		t.Errorf("rule read back: %+v", got)
	}
	if err := f.client.PutRule(ctx, rule, props(100)); err != nil {
		t.Fatal(err)
	}
	nsg, err := f.client.GetNSG(ctx, f.nsg)
	if err != nil {
		t.Fatal(err)
	}
	if len(nsg.Rules) != 1 || nsg.Etag == "" {
		t.Errorf("group: %+v (default rules must be left out)", nsg)
	}
	if existed, err := f.client.DeleteRule(ctx, rule, nsg.Etag); err != nil || !existed {
		t.Fatalf("conditional delete: %v %v", existed, err)
	}
	if existed, err := f.client.DeleteRule(ctx, rule, ""); err != nil || existed {
		t.Fatalf("delete of a missing rule: %v %v", existed, err)
	}

	entries := f.srv.Journal.Since(0)
	if len(f.rw.urls) != len(entries) {
		t.Fatalf("%d requests sent, %d served", len(f.rw.urls), len(entries))
	}
	var methods []string
	polls := 0
	for i, e := range entries {
		methods = append(methods, e.String())
		poll := strings.HasPrefix(e.Path, "/operations/")
		if poll {
			// a poll follows the operation URL unchanged, on the base host
			if polls >= len(announced) || f.rw.urls[i] != announced[polls] {
				t.Errorf("poll %d went to %s, want the operation URL unchanged (announced %v)", polls, f.rw.urls[i], announced)
			}
			if f.rw.hosts[i] != strings.TrimPrefix(f.srv.URL, "https://") {
				t.Errorf("poll %s went to the host %s", e, f.rw.hosts[i])
			}
			polls++
		} else if e.APIVersion != network.APIVersion {
			t.Errorf("%s has api-version %q", e, e.APIVersion)
		}
		switch {
		case e.Method == http.MethodGet && (e.IfNoneMatch != "" || e.IfMatch != ""):
			t.Errorf("read or poll %s carries a condition (If-None-Match %q, If-Match %q)", e, e.IfNoneMatch, e.IfMatch)
		case e.Method == http.MethodPut && e.IfMatch != "":
			t.Errorf("%s carries If-Match", e)
		case e.Method == http.MethodDelete && e.IfNoneMatch != "":
			t.Errorf("%s carries If-None-Match", e)
		case poll && e.Method != http.MethodGet:
			t.Errorf("poll %s is not a GET", e)
		}
	}
	if polls != 3 || len(announced) != 3 {
		t.Errorf("%d polls, %d operation URLs announced", polls, len(announced))
	}
	// create, poll, get, put, poll, get group, conditional delete, poll, delete of a missing rule
	want := []string{"PUT", "GET", "GET", "PUT", "GET", "GET", "DELETE", "GET", "DELETE"}
	if len(entries) != len(want) {
		t.Fatalf("requests: %v", methods)
	}
	for i, e := range entries {
		if e.Method != want[i] {
			t.Fatalf("requests: %v", methods)
		}
	}
	if entries[0].IfNoneMatch != "*" {
		t.Error("the create does not carry If-None-Match: *")
	}
	if entries[3].IfNoneMatch != "" {
		t.Error("the update carries If-None-Match")
	}
	if entries[6].IfMatch != nsg.Etag || entries[8].IfMatch != "" {
		t.Errorf("If-Match: conditional delete %q, plain delete %q", entries[6].IfMatch, entries[8].IfMatch)
	}
}

func TestNotFoundAndErrors(t *testing.T) {
	f := start(t)
	ctx := context.Background()
	_, err := f.client.GetRule(ctx, f.nsg+"/securityRules/none")
	if !errors.Is(err, network.ErrNotFound) {
		t.Errorf("missing rule: %v", err)
	}
	gone := azurenetworkfake.NSGID("00000000-0000-0000-0000-000000000000", "network", "gone")
	if _, err := f.client.GetNSG(ctx, gone); !errors.Is(err, network.ErrNotFound) {
		t.Errorf("missing group: %v", err)
	}
	if _, err := f.client.DeleteRule(ctx, gone+"/securityRules/x", ""); !errors.Is(err, network.ErrNotFound) {
		t.Errorf("delete in a missing group: %v", err)
	}
	if err := createRule(f.client, ctx, f.nsg+"/securityRules/a", props(100)); err != nil {
		t.Fatal(err)
	}
	err = createRule(f.client, ctx, f.nsg+"/securityRules/b", props(100))
	var ae *network.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Code != "SecurityRuleConflict" || ae.Message == "" {
		t.Errorf("conflict: %#v", err)
	}
	if errors.Is(err, network.ErrNotFound) {
		t.Error("a 400 matches ErrNotFound")
	}
	if !strings.Contains(err.Error(), "400 SecurityRuleConflict") {
		t.Errorf("text: %q", err.Error())
	}
	err = createRule(f.client, ctx, f.nsg+"/securityRules/A", props(101))
	if !errors.As(err, &ae) || ae.Status != http.StatusPreconditionFailed {
		t.Errorf("create of an existing name: %v", err)
	}
}

// A 404 from an operation poll says nothing about the rule or its group, so it never
// matches ErrNotFound; only the answer to the request itself can.
func TestLostOperationIsNotNotFound(t *testing.T) {
	f := start(t)
	ctx := context.Background()
	rule := f.nsg + "/securityRules/a"
	for name, write := range map[string]func() error{
		"create": func() error { return createRule(f.client, ctx, rule, props(100)) },
		"update": func() error { return f.client.PutRule(ctx, rule, props(100)) },
		"delete": func() error { _, err := f.client.DeleteRule(ctx, rule, ""); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if name == "delete" {
				if err := f.client.PutRule(ctx, rule, props(100)); err != nil {
					t.Fatal(err)
				}
			}
			f.srv.LoseOperation()
			err := write()
			var ae *network.APIError
			if !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
				t.Fatalf("got %v", err)
			}
			if errors.Is(err, network.ErrNotFound) {
				t.Errorf("a 404 from the operation poll matches ErrNotFound: %v", err)
			}
			if !strings.Contains(err.Error(), "operation") {
				t.Errorf("text %q does not say the operation was not found", err.Error())
			}
		})
	}
}

func TestFailedOperationCarriesItsCode(t *testing.T) {
	f := start(t)
	f.srv.FailOperation("InvalidRequestFormat")
	err := createRule(f.client, context.Background(), f.nsg+"/securityRules/a", props(100))
	var ae *network.APIError
	if !errors.As(err, &ae) || ae.Status != 0 || ae.Code != "InvalidRequestFormat" {
		t.Fatalf("got %#v", err)
	}
	if !strings.Contains(err.Error(), "InvalidRequestFormat") {
		t.Errorf("text: %q", err.Error())
	}
}

func TestPollingHonoursRetryAfterWithinBounds(t *testing.T) {
	f := start(t)
	f.srv.SlowOperation()
	if err := createRule(f.client, context.Background(), f.nsg+"/securityRules/a", props(100)); err != nil {
		t.Fatal(err)
	}
	// first poll after the default pause, the second after the one second the fake asks for
	want := []time.Duration{2 * time.Second, time.Second}
	if len(f.sleeps.all) != 2 || f.sleeps.all[0] != want[0] || f.sleeps.all[1] != want[1] {
		t.Errorf("pauses %v, want %v", f.sleeps.all, want)
	}

	f.rw.rewrite = func(r *http.Response) {
		if r.Request.Method == http.MethodPut {
			r.Header.Set("Retry-After", "3600")
		}
	}
	f.sleeps.all = nil
	if err := f.client.PutRule(context.Background(), f.nsg+"/securityRules/a", props(100)); err != nil {
		t.Fatal(err)
	}
	if len(f.sleeps.all) != 1 || f.sleeps.all[0] != 10*time.Second {
		t.Errorf("pauses %v, want the cap of 10s", f.sleeps.all)
	}

	// a pause Azure asks for is never shorter than a second
	for header, want := range map[string]time.Duration{"0": time.Second, "-5": 2 * time.Second, "soon": 2 * time.Second, "1": time.Second} {
		f.rw.rewrite = func(r *http.Response) {
			if r.Request.Method == http.MethodPut {
				r.Header.Set("Retry-After", header)
			}
		}
		f.sleeps.all = nil
		if err := f.client.PutRule(context.Background(), f.nsg+"/securityRules/a", props(100)); err != nil {
			t.Fatal(err)
		}
		if len(f.sleeps.all) != 1 || f.sleeps.all[0] != want {
			t.Errorf("Retry-After %q: pauses %v, want %v", header, f.sleeps.all, want)
		}
	}
}

func TestPollURLOnAnotherHostIsRefused(t *testing.T) {
	for name, target := range map[string]string{
		"other host":   "https://attacker.example/operations/1?api-version=2024-07-01",
		"plain http":   "", // filled below
		"other port":   "", // filled below
		"unparsable":   "https://%zz",
		"no host":      "/operations/1",
		"other scheme": "ftp://localhost/operations/1",
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			switch name {
			case "plain http":
				target = strings.Replace(f.srv.URL, "https://", "http://", 1) + "/operations/1"
			case "other port":
				target = "https://localhost:1/operations/1"
			}
			f.rw.rewrite = func(r *http.Response) {
				if r.Request.Method == http.MethodPut {
					r.Header.Set("Azure-AsyncOperation", target)
				}
			}
			err := createRule(f.client, context.Background(), f.nsg+"/securityRules/a", props(100))
			if err == nil || !strings.Contains(err.Error(), "not on the Resource Manager host") {
				t.Fatalf("got %v", err)
			}
			if len(f.rw.hosts) != 1 {
				t.Errorf("requests went to %v; only the write may be sent", f.rw.hosts)
			}
		})
	}
}

func TestLocationIsPolledWhenNoOperationHeader(t *testing.T) {
	f := start(t)
	f.rw.rewrite = func(r *http.Response) {
		if r.Request.Method == http.MethodPut {
			r.Header.Set("Location", r.Header.Get("Azure-AsyncOperation"))
			r.Header.Del("Azure-AsyncOperation")
		}
	}
	if err := createRule(f.client, context.Background(), f.nsg+"/securityRules/a", props(100)); err != nil {
		t.Fatal(err)
	}
	if n := len(f.srv.Journal.Since(0)); n != 2 {
		t.Errorf("%d requests, want the write and one poll", n)
	}
}

func TestDroppedReplyIsSentAgain(t *testing.T) {
	f := start(t)
	f.srv.DropNextReply()
	err := createRule(f.client, context.Background(), f.nsg+"/securityRules/a", props(100))
	var ae *network.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusPreconditionFailed {
		t.Fatalf("the repeated create-only write must answer 412, got %v", err)
	}
	if _, ok := f.srv.Rule(f.nsg + "/securityRules/a"); !ok {
		t.Error("the rule is missing")
	}
	if len(f.sleeps.all) != 1 || f.sleeps.all[0] != time.Second {
		t.Errorf("pauses %v", f.sleeps.all)
	}
}

// A failed create reports whether it may have left the rule behind. Only an error
// answer to a write that was sent once rules that out.
func TestCreateRuleReportsWhetherTheRuleMayExist(t *testing.T) {
	for name, c := range map[string]struct {
		control  func(f fixture)
		mayExist bool
	}{
		"refused": {func(f fixture) { f.srv.FailNext(http.MethodPut, http.StatusBadRequest, "InvalidRequestFormat") }, false},
		"name taken": {func(f fixture) {
			f.srv.Seed(f.nsg, azurenetworkfake.Rule{Name: "a", Direction: "Inbound", Access: "Allow", Priority: 300})
		}, false},
		"busy":                       {func(f fixture) { f.srv.Busy() }, false},
		"unavailable":                {func(f fixture) { f.srv.FailNext(http.MethodPut, http.StatusServiceUnavailable, "ServiceUnavailable") }, true},
		"server error":               {func(f fixture) { f.srv.FailNext(http.MethodPut, http.StatusInternalServerError, "InternalServerError") }, true},
		"answer lost, then 412":      {func(f fixture) { f.srv.DropNextReply() }, true},
		"accepted, operation failed": {func(f fixture) { f.srv.LeaveFailed("InternalServerError") }, true},
		"accepted, operation lost":   {func(f fixture) { f.srv.LoseOperation() }, true},
		"never answered":             {func(f fixture) { f.srv.Close() }, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			c.control(f)
			mayExist, err := f.client.CreateRule(context.Background(), f.nsg+"/securityRules/a", props(100))
			if err == nil {
				t.Fatal("the create did not fail")
			}
			if mayExist != c.mayExist {
				t.Errorf("mayExist = %v after %v", mayExist, err)
			}
		})
	}
}

func TestTransportErrorsEndAfterThreeAttempts(t *testing.T) {
	f := start(t)
	f.srv.Close()
	_, err := f.client.GetNSG(context.Background(), f.nsg)
	if err == nil || !strings.Contains(err.Error(), "cannot reach Azure Resource Manager") {
		t.Fatalf("got %v", err)
	}
	if len(f.rw.hosts) != 3 {
		t.Errorf("%d attempts, want 3", len(f.rw.hosts))
	}
}

func TestContextEndsTheWait(t *testing.T) {
	f := start(t)
	f.srv.SlowOperation()
	ctx, cancel := context.WithCancel(context.Background())
	f.client.SetSleep(func(context.Context, time.Duration) error { cancel(); return context.Canceled })
	if err := createRule(f.client, ctx, f.nsg+"/securityRules/a", props(100)); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestPathSegmentsAreEscaped(t *testing.T) {
	f := start(t)
	nsg := f.srv.AddNSG("00000000-0000-0000-0000-000000000000", "İstanbul ağ", "shared")
	if err := createRule(f.client, context.Background(), nsg+"/securityRules/a", props(100)); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.srv.Rule(nsg + "/securityRules/a"); !ok {
		t.Error("the rule did not reach the group")
	}
}

func TestTokenNeverLogged(t *testing.T) {
	f := start(t)
	var buf bytes.Buffer
	ctx := tflogtest.RootLogger(context.Background(), &buf)
	rule := f.nsg + "/securityRules/a"
	_ = createRule(f.client, ctx, rule, props(100))
	_, _ = f.client.GetRule(ctx, rule)
	_, _ = f.client.DeleteRule(ctx, rule, "")
	f.srv.FailNext(http.MethodGet, http.StatusUnauthorized, "InvalidAuthenticationToken")
	_, _ = f.client.GetNSG(ctx, f.nsg)
	if !strings.Contains(buf.String(), "resource manager request") {
		t.Fatalf("nothing was logged: %q", buf.String())
	}
	if strings.Contains(buf.String(), token) || strings.Contains(buf.String(), "Bearer") {
		t.Error("the token is in the log")
	}
	if !strings.Contains(buf.String(), `"code":"InvalidAuthenticationToken"`) {
		t.Errorf("the error code of a refused request is not in the log: %q", buf.String())
	}
	if strings.Contains(buf.String(), "shared") {
		t.Error("the log holds resource names instead of path templates")
	}
}
