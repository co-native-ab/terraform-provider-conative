package provider

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest"
	"github.com/co-native-ab/terraform-provider-conative/internal/acctest/azurenetworkfake"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

const unitToken = "eyJ-a-unit-test-token"

// ruleFixture is a resource of one direction wired to its own network fake.
type ruleFixture struct {
	t      *testing.T
	srv    *azurenetworkfake.Server
	res    *armNSGRuleResource
	schema schema.Schema
	nsg    string
	sleeps int
	// httpClient trusts the fake.
	httpClient *http.Client
}

func newRuleFixture(t *testing.T, dir nsgrule.Direction) *ruleFixture {
	t.Helper()
	certs, err := acctest.NewCerts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := azurenetworkfake.Start(certs.Server, unitToken)
	t.Cleanup(srv.Close)
	c, err := network.New(srv.URL, unitToken, certs.HTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	f := &ruleFixture{t: t, srv: srv, httpClient: certs.HTTPClient(), nsg: srv.AddNSG("00000000-0000-0000-0000-000000000000", "network", "shared")}
	sleep := func(ctx context.Context, _ time.Duration) error { f.sleeps++; return ctx.Err() }
	c.SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	f.res = &armNSGRuleResource{direction: dir, data: &providerData{arm: &armAccess{
		client: c, sleep: sleep, jitter: func(d time.Duration) time.Duration { return d },
	}}}
	var sr resource.SchemaResponse
	f.res.Schema(context.Background(), resource.SchemaRequest{}, &sr)
	f.schema = sr.Schema
	return f
}

// model is the state of the default rule at a priority.
func (f *ruleFixture) model(priority int64) armNSGRuleModel {
	m := emptyARMNSGRuleModel()
	m.ID = types.StringValue(f.nsg + "/securityRules/web")
	m.NetworkSecurityGroupID, m.Name = types.StringValue(f.nsg), types.StringValue("web")
	m.Protocol, m.SourcePortRange, m.DestinationPortRange = types.StringValue("Tcp"), types.StringValue("*"), types.StringValue("443")
	m.SourceAddressPrefix, m.DestinationAddressPrefix = types.StringValue("10.0.0.0/8"), types.StringValue("*")
	if priority > 0 {
		m.Priority = types.Int64Value(priority)
	}
	return m
}

func (f *ruleFixture) seed(name, dir, access string, priority int64) {
	f.srv.Seed(f.nsg, azurenetworkfake.Rule{Name: name, Direction: dir, Access: access, Priority: priority, Properties: map[string]any{
		"protocol": "Tcp", "sourcePortRange": "*", "destinationPortRange": "443", "sourceAddressPrefix": "10.0.0.0/8", "destinationAddressPrefix": "*",
	}})
}

func (f *ruleFixture) empty() tftypes.Value {
	return tftypes.NewValue(f.schema.Type().TerraformType(context.Background()), nil)
}

func (f *ruleFixture) state(m armNSGRuleModel) tfsdk.State {
	f.t.Helper()
	s := tfsdk.State{Schema: f.schema, Raw: f.empty()}
	if d := s.Set(context.Background(), m); d.HasError() {
		f.t.Fatal(d)
	}
	return s
}

func (f *ruleFixture) plan(m armNSGRuleModel) tfsdk.Plan {
	s := f.state(m)
	return tfsdk.Plan{Schema: f.schema, Raw: s.Raw}
}

func (f *ruleFixture) get(s tfsdk.State) armNSGRuleModel {
	f.t.Helper()
	var m armNSGRuleModel
	if d := s.Get(context.Background(), &m); d.HasError() {
		f.t.Fatal(d)
	}
	return m
}

func (f *ruleFixture) read(m armNSGRuleModel) resource.ReadResponse {
	resp := resource.ReadResponse{State: f.state(m)}
	f.res.Read(context.Background(), resource.ReadRequest{State: f.state(m)}, &resp)
	return resp
}

func (f *ruleFixture) create(m armNSGRuleModel) resource.CreateResponse {
	resp := resource.CreateResponse{State: tfsdk.State{Schema: f.schema, Raw: f.empty()}}
	f.res.Create(context.Background(), resource.CreateRequest{Plan: f.plan(m)}, &resp)
	return resp
}

func onlyError(t *testing.T, d diag.Diagnostics) diag.Diagnostic {
	t.Helper()
	if len(d.Errors()) != 1 {
		t.Fatalf("want one error, got %v", d)
	}
	return d.Errors()[0]
}

func TestReadRemovesOnlyAfterNotFound(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	resp := f.read(f.model(100))
	if resp.Diagnostics.HasError() || !resp.State.Raw.IsNull() {
		t.Fatalf("a missing rule must be removed: %v", resp.Diagnostics)
	}

	f.seed("web", "Inbound", "Allow", 100)
	f.srv.FailNext(http.MethodGet, http.StatusInternalServerError, "InternalServerError")
	resp = f.read(f.model(100))
	d := onlyError(t, resp.Diagnostics)
	if d.Summary() != "Cannot read the security rule" || !strings.Contains(d.Detail(), "InternalServerError") || resp.State.Raw.IsNull() {
		t.Errorf("%s: %s (state removed: %v)", d.Summary(), d.Detail(), resp.State.Raw.IsNull())
	}

	f.srv.FailNext(http.MethodGet, http.StatusForbidden, "AuthorizationFailed")
	if resp := f.read(f.model(100)); !resp.Diagnostics.HasError() || resp.State.Raw.IsNull() {
		t.Error("a refused read must keep the state")
	}

	resp = f.read(f.model(0))
	if resp.Diagnostics.HasError() || f.get(resp.State).Priority.ValueInt64() != 100 {
		t.Errorf("read: %v %v", resp.Diagnostics, f.get(resp.State).Priority)
	}
}

func TestReadRefusesARuleThatIsNoLongerAnAllowRuleOfTheDirection(t *testing.T) {
	for _, c := range []struct {
		dir           nsgrule.Direction
		live, access  string
		summary, text string
	}{
		{nsgrule.Inbound, "Inbound", "Deny", "The security rule is no longer an inbound Allow rule", "is an Inbound Deny rule"},
		{nsgrule.Inbound, "Outbound", "Allow", "The security rule is no longer an inbound Allow rule", "is an Outbound Allow rule"},
		{nsgrule.Outbound, "Inbound", "Allow", "The security rule is no longer an outbound Allow rule", "is an Inbound Allow rule"},
	} {
		f := newRuleFixture(t, c.dir)
		f.seed("web", c.live, c.access, 100)
		d := onlyError(t, f.read(f.model(100)).Diagnostics)
		if d.Summary() != c.summary || !strings.Contains(d.Detail(), c.text) {
			t.Errorf("%s: %s", d.Summary(), d.Detail())
		}
	}
}

func TestReadKeepsTheConfiguredForm(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	f.srv.Seed(f.nsg, azurenetworkfake.Rule{Name: "web", Direction: "Inbound", Access: "Allow", Priority: 130, Properties: map[string]any{
		"protocol": "Tcp", "sourcePortRanges": []any{"*"}, "destinationPortRange": "443",
		"sourceAddressPrefix": "10.0.0.0/8", "destinationAddressPrefix": "*",
	}})
	resp := f.read(f.model(0))
	m := f.get(resp.State)
	if m.SourcePortRange.ValueString() != "*" || !m.SourcePortRanges.IsNull() || m.Priority.ValueInt64() != 130 {
		t.Errorf("source ports %v %v", m.SourcePortRange, m.SourcePortRanges)
	}
}

func TestUpdateRetriesBusyAndThrottledAndKeepsThePriority(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	f.seed("web", "Inbound", "Allow", 250)
	f.srv.Busy()
	f.srv.Throttle()
	plan := f.model(0)
	plan.DestinationPortRange = types.StringValue("8443")
	plan.Priority = types.Int64Unknown()
	mark := f.srv.Journal.Mark()
	resp := resource.UpdateResponse{State: f.state(f.model(250))}
	f.res.Update(context.Background(), resource.UpdateRequest{Plan: f.plan(plan), State: f.state(f.model(250))}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	m := f.get(resp.State)
	if m.Priority.ValueInt64() != 250 || m.ID.ValueString() != f.nsg+"/securityRules/web" {
		t.Errorf("state %v %v", m.Priority, m.ID)
	}
	w := f.srv.Journal.WritesSince(mark)
	if len(w) != 3 || f.sleeps != 2 {
		t.Errorf("writes %v, pauses %d", w, f.sleeps)
	}
	for _, e := range w {
		if e.IfNoneMatch != "" || e.IfMatch != "" {
			t.Errorf("%s carries a condition", e)
		}
	}
	r, _ := f.srv.Rule(f.nsg + "/securityRules/web")
	if r.Priority != 250 || r.Properties["destinationPortRange"] != "8443" || r.Direction != "Inbound" || r.Access != "Allow" {
		t.Errorf("rule %+v", r)
	}
}

func TestUpdateFailsOnOtherErrors(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	f.seed("web", "Inbound", "Allow", 250)
	f.srv.FailNext(http.MethodPut, http.StatusBadRequest, "InvalidRequestFormat")
	resp := resource.UpdateResponse{State: f.state(f.model(250))}
	f.res.Update(context.Background(), resource.UpdateRequest{Plan: f.plan(f.model(250)), State: f.state(f.model(250))}, &resp)
	d := onlyError(t, resp.Diagnostics)
	if d.Summary() != "Cannot update the security rule" || !strings.Contains(d.Detail(), "InvalidRequestFormat") || f.sleeps != 0 {
		t.Errorf("%s: %s", d.Summary(), d.Detail())
	}
}

func TestDelete(t *testing.T) {
	cases := map[string]struct {
		setup   func(f *ruleFixture)
		wantErr string
		sleeps  int
	}{
		"existing":      {func(f *ruleFixture) { f.seed("web", "Inbound", "Allow", 100) }, "", 0},
		"rule missing":  {func(*ruleFixture) {}, "", 0},
		"group missing": {func(f *ruleFixture) { f.srv.RemoveNSG(f.nsg) }, "", 0},
		"busy then gone": {func(f *ruleFixture) {
			f.seed("web", "Inbound", "Allow", 100)
			f.srv.Busy()
		}, "", 1},
		"throttled": {func(f *ruleFixture) { f.srv.Throttle() }, "", 1},
		"busy many times": {func(f *ruleFixture) {
			f.seed("web", "Inbound", "Allow", 100)
			for range 40 {
				f.srv.Busy()
			}
		}, "", 40},
		"refused": {func(f *ruleFixture) {
			f.srv.FailNext(http.MethodDelete, http.StatusForbidden, "AuthorizationFailed")
		}, "AuthorizationFailed", 0},
		"operation lost": {func(f *ruleFixture) {
			f.seed("web", "Inbound", "Allow", 100)
			f.srv.LoseOperation()
		}, "404", 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRuleFixture(t, nsgrule.Inbound)
			c.setup(f)
			var resp resource.DeleteResponse
			f.res.Delete(context.Background(), resource.DeleteRequest{State: f.state(f.model(100))}, &resp)
			if c.wantErr == "" && resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			if c.wantErr != "" {
				d := onlyError(t, resp.Diagnostics)
				if d.Summary() != "Cannot delete the security rule" || !strings.Contains(d.Detail(), c.wantErr) {
					t.Errorf("%s: %s", d.Summary(), d.Detail())
				}
			}
			if f.sleeps != c.sleeps {
				t.Errorf("%d pauses, want %d", f.sleeps, c.sleeps)
			}
			if _, ok := f.srv.Rule(f.nsg + "/securityRules/web"); ok && c.wantErr == "" {
				t.Error("the rule is still there")
			}
		})
	}
}

func (f *ruleFixture) importState(id string) resource.ImportStateResponse {
	resp := resource.ImportStateResponse{State: tfsdk.State{Schema: f.schema, Raw: f.empty()}}
	f.res.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, &resp)
	return resp
}

func TestImportKeepsTheIDAsTypedAndChecksTheRule(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Outbound)
	f.seed("web", "Outbound", "Allow", 100)
	f.seed("deny", "Outbound", "Deny", 4000)
	f.seed("in", "Inbound", "Allow", 100)
	typed := strings.Replace(f.nsg, "resourceGroups", "RESOURCEGROUPS", 1) + "/securityRules/WEB"
	resp := f.importState(typed)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	m := f.get(resp.State)
	if m.ID.ValueString() != typed || m.NetworkSecurityGroupID.ValueString() != strings.TrimSuffix(typed, "/securityRules/WEB") ||
		m.Name.ValueString() != "WEB" || !m.Priority.IsNull() || !m.Protocol.IsNull() {
		t.Errorf("imported %+v", m)
	}
	for id, want := range map[string]string{
		f.nsg + "/securityRules/deny":    "is an Outbound Deny rule",
		f.nsg + "/securityRules/in":      "is an Inbound Allow rule",
		f.nsg + "/securityRules/missing": "404",
		f.nsg:                            "is not a security rule ID",
	} {
		d := onlyError(t, f.importState(id).Diagnostics)
		if !strings.Contains(d.Detail(), want) {
			t.Errorf("%s: %s: %s", id, d.Summary(), d.Detail())
		}
	}
}

func TestCreateErrorSummaries(t *testing.T) {
	cases := []struct {
		name, summary, detail string
		setup                 func(f *ruleFixture)
	}{
		{"deny in range", "Cannot claim a priority for the security rule", `Deny rule "block"`, func(f *ruleFixture) { f.seed("block", "Inbound", "Deny", 300) }},
		{"rejected", "Azure rejected the security rule", "InvalidRequestFormat", func(f *ruleFixture) {
			f.srv.FailNext(http.MethodPut, http.StatusBadRequest, "InvalidRequestFormat")
		}},
		{"rejected by the operation", "Azure rejected the security rule", "InvalidResourceReference", func(f *ruleFixture) {
			f.srv.FailOperation("InvalidResourceReference")
		}},
		{"name taken", "A security rule with this name already exists", "rule exists but is not an inbound Allow rule", func(f *ruleFixture) {
			f.seed("WEB", "Outbound", "Allow", 300)
		}},
		{"read refused", "Cannot read the network security group", "AuthorizationFailed", func(f *ruleFixture) {
			f.srv.FailNext(http.MethodGet, http.StatusForbidden, "AuthorizationFailed")
		}},
		{"name taken by an identical rule", "A security rule with this name already exists", "import it by its ID", func(f *ruleFixture) {
			f.seed("web", "Inbound", "Allow", 300)
		}},
		{"other", "Cannot create the security rule", "AuthorizationFailed", func(f *ruleFixture) {
			f.srv.LeaveFailed("CanceledAndSupersededDueToAnotherOperation")
			f.srv.FailNext(http.MethodDelete, http.StatusForbidden, "AuthorizationFailed")
		}},
		{"operation lost", "Azure rejected the security rule", "The rule may exist in Azure all the same", func(f *ruleFixture) {
			f.srv.LoseOperation()
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newRuleFixture(t, nsgrule.Inbound)
			c.setup(f)
			plan := f.model(0)
			plan.ID, plan.Priority = types.StringUnknown(), types.Int64Unknown()
			resp := f.create(plan)
			d := onlyError(t, resp.Diagnostics)
			if d.Summary() != c.summary || !strings.Contains(d.Detail(), c.detail) {
				t.Errorf("%q: %q", d.Summary(), d.Detail())
			}
		})
	}
	// no answer from Azure, or a cancellation, is a failed create, not a rejection
	t.Run("no answer", func(t *testing.T) {
		f := newRuleFixture(t, nsgrule.Inbound)
		hc := *f.httpClient
		hc.Transport = failingPuts{base: f.httpClient.Transport}
		c, err := network.New(f.srv.URL, unitToken, &hc)
		if err != nil {
			t.Fatal(err)
		}
		c.SetSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
		f.res.data.(*providerData).arm.client = c
		plan := f.model(0)
		plan.ID, plan.Priority = types.StringUnknown(), types.Int64Unknown()
		d := onlyError(t, f.create(plan).Diagnostics)
		if d.Summary() != "Cannot create the security rule" || !strings.Contains(d.Detail(), "unexpected EOF") {
			t.Errorf("%q: %q", d.Summary(), d.Detail())
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		f := newRuleFixture(t, nsgrule.Inbound)
		ctx, cancel := context.WithCancel(context.Background())
		f.srv.BeforePut(cancel)
		plan := f.model(0)
		plan.ID, plan.Priority = types.StringUnknown(), types.Int64Unknown()
		resp := resource.CreateResponse{State: tfsdk.State{Schema: f.schema, Raw: f.empty()}}
		f.res.Create(ctx, resource.CreateRequest{Plan: f.plan(plan)}, &resp)
		d := onlyError(t, resp.Diagnostics)
		if d.Summary() != "Cannot create the security rule" || !strings.Contains(d.Detail(), "cancel") || strings.Contains(d.Detail(), "ran out") {
			t.Errorf("%q: %q", d.Summary(), d.Detail())
		}
	})
	if createErrorSummary(context.DeadlineExceeded) != "Cannot create the security rule" {
		t.Error("an error that is not a claim error must use the default summary")
	}
	if createErrorSummary(&nsgrule.ClaimError{Kind: nsgrule.KindOther, Err: context.Canceled}) != "Cannot create the security rule" {
		t.Error("KindOther must use the default summary")
	}
}

func TestCreateSetsStateWithoutReadingBack(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	f.seed("a", "Inbound", "Allow", 100)
	plan := f.model(0)
	plan.ID, plan.Priority = types.StringUnknown(), types.Int64Unknown()
	mark := f.srv.Journal.Mark()
	resp := f.create(plan)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	m := f.get(resp.State)
	if m.Priority.ValueInt64() != 101 || m.ID.ValueString() != f.nsg+"/securityRules/web" || m.Protocol.ValueString() != "Tcp" {
		t.Errorf("state %+v", m)
	}
	for _, e := range f.srv.Journal.Since(mark) {
		if e.Method == http.MethodGet && strings.Contains(e.Path, "/securityRules/") {
			t.Errorf("create read the rule back: %s", e)
		}
	}
}

func TestCreateHonoursTheCreateTimeout(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	// The create's answer is lost and the rule it wrote stays in a transitional state.
	arm := f.res.data.(*providerData).arm
	f.srv.DropNextReply()
	arm.client.SetSleep(func(ctx context.Context, _ time.Duration) error {
		f.srv.SetState(f.nsg+"/securityRules/web", "Updating")
		return ctx.Err()
	})
	pauses := 0
	arm.sleep = func(ctx context.Context, _ time.Duration) error {
		// The pause after the 412 to the repeated write passes; the wait for the rule does not.
		if pauses++; pauses == 1 {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	plan := f.model(0)
	plan.ID, plan.Priority = types.StringUnknown(), types.Int64Unknown()
	plan.Timeouts = timeoutsObject(t, map[string]string{"create": "50ms"})
	d := onlyError(t, f.create(plan).Diagnostics)
	if d.Summary() != "Cannot claim a priority for the security rule" || !strings.Contains(d.Detail(), "Updating") {
		t.Errorf("%s: %s", d.Summary(), d.Detail())
	}
}

func TestModifyPlanRequiresAPriorityInState(t *testing.T) {
	f := newRuleFixture(t, nsgrule.Inbound)
	run := func(state, plan tftypes.Value) diag.Diagnostics {
		resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: f.schema, Raw: plan}}
		f.res.ModifyPlan(context.Background(), resource.ModifyPlanRequest{
			State: tfsdk.State{Schema: f.schema, Raw: state}, Plan: tfsdk.Plan{Schema: f.schema, Raw: plan},
		}, &resp)
		return resp.Diagnostics
	}
	moved := f.state(f.model(0)).Raw
	full := f.state(f.model(100)).Raw
	d := run(moved, moved)
	if !d.HasError() || d.Errors()[0].Summary() != "The security rule's priority is not in state" ||
		!strings.Contains(d.Errors()[0].Detail(), "`terraform apply` once without `-refresh=false`") {
		t.Errorf("moved: %v", d)
	}
	for name, c := range map[string][2]tftypes.Value{
		"in state": {full, full}, "create": {f.empty(), full}, "destroy": {moved, f.empty()},
	} {
		if d := run(c[0], c[1]); d.HasError() {
			t.Errorf("%s: %v", name, d)
		}
	}
}

// An update never moves a rule to another group or name: the plan modifiers replace the
// resource for that, and Update refuses a plan that would do it anyway.
func TestUpdateRefusesAnIdentityChange(t *testing.T) {
	for name, change := range map[string]func(m *armNSGRuleModel, nsg string){
		"group": func(m *armNSGRuleModel, nsg string) { m.NetworkSecurityGroupID = types.StringValue(nsg) },
		"name":  func(m *armNSGRuleModel, _ string) { m.Name = types.StringValue("api") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRuleFixture(t, nsgrule.Inbound)
			f.seed("web", "Inbound", "Allow", 250)
			other := f.srv.AddNSG("00000000-0000-0000-0000-000000000000", "network", "other")
			plan := f.model(250)
			change(&plan, other)
			mark := f.srv.Journal.Mark()
			resp := resource.UpdateResponse{State: f.state(f.model(250))}
			f.res.Update(context.Background(), resource.UpdateRequest{Plan: f.plan(plan), State: f.state(f.model(250))}, &resp)
			d := onlyError(t, resp.Diagnostics)
			if d.Summary() != "Cannot update the security rule" ||
				!strings.Contains(d.Detail(), "an update cannot move a rule") ||
				!strings.Contains(d.Detail(), "Nothing was changed in Azure") ||
				!strings.Contains(d.Detail(), "Plan again") {
				t.Errorf("%s: %s", d.Summary(), d.Detail())
			}
			if !resp.State.Raw.Equal(f.state(f.model(250)).Raw) {
				t.Error("the refused update changed the state")
			}
			if w := f.srv.Journal.WritesSince(mark); len(w) > 0 {
				t.Errorf("writes %v", w)
			}
		})
	}
	// a change in letter case only is the same rule
	f := newRuleFixture(t, nsgrule.Inbound)
	f.seed("web", "Inbound", "Allow", 250)
	plan := f.model(250)
	plan.NetworkSecurityGroupID = types.StringValue(strings.ToLower(f.nsg))
	plan.Name = types.StringValue("WEB")
	resp := resource.UpdateResponse{State: f.state(f.model(250))}
	f.res.Update(context.Background(), resource.UpdateRequest{Plan: f.plan(plan), State: f.state(f.model(250))}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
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
