package azurenetworkfake_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest"
	"github.com/co-native-ab/terraform-provider-conative/internal/acctest/azurenetworkfake"
)

const token = "a-network-test-token"

type harness struct {
	t   *testing.T
	srv *azurenetworkfake.Server
	hc  *http.Client
	nsg string
}

func start(t *testing.T) *harness {
	t.Helper()
	certs, err := acctest.NewCerts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := azurenetworkfake.Start(certs.Server, token)
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, hc: certs.HTTPClient(), nsg: srv.AddNSG("sub", "rg", "nsg")}
}

// answer is what a test needs of a response; the body is read and closed by do.
type answer struct {
	StatusCode int
	Header     http.Header
}

func (h *harness) do(method, path string, headers map[string]string, body any) (answer, map[string]any) {
	h.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	url := h.srv.URL + path
	if !strings.Contains(path, "?") {
		url += "?api-version=" + azurenetworkfake.APIVersion
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.hc.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return answer{StatusCode: resp.StatusCode, Header: resp.Header}, out
}

func ruleBody(dir string, priority int) map[string]any {
	return map[string]any{"properties": map[string]any{
		"priority": priority, "direction": dir, "access": "Allow", "protocol": "Tcp",
		"sourcePortRange": "*", "destinationPortRange": "443", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*",
	}}
}

func code(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func TestTokenAndAPIVersionAreChecked(t *testing.T) {
	h := start(t)
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+h.nsg+"?api-version="+azurenetworkfake.APIVersion, nil)
	req.Header.Set("Authorization", "Bearer other")
	resp, err := h.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token: status %d", resp.StatusCode)
	}
	a, body := h.do(http.MethodGet, h.nsg+"?api-version=2023-09-01", nil, nil)
	if a.StatusCode != http.StatusBadRequest || code(body) != "InvalidApiVersionParameter" {
		t.Errorf("wrong api-version: %d %v", a.StatusCode, body)
	}
	if resp, _ := h.do(http.MethodGet, h.nsg, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("good request: %d", resp.StatusCode)
	}
	entries := h.srv.Journal.Since(0)
	if len(entries) != 3 || entries[1].APIVersion != "2023-09-01" {
		t.Errorf("journal: %+v", entries)
	}
}

func TestCreateOnlyAndConflicts(t *testing.T) {
	h := start(t)
	ifNone := map[string]string{"If-None-Match": "*"}
	resp, _ := h.do(http.MethodPut, h.nsg+"/securityRules/a", ifNone, ruleBody("Inbound", 100))
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Azure-AsyncOperation") == "" {
		t.Fatalf("create: %d, operation %q", resp.StatusCode, resp.Header.Get("Azure-AsyncOperation"))
	}
	op := strings.TrimPrefix(resp.Header.Get("Azure-AsyncOperation"), h.srv.URL)
	if _, body := h.do(http.MethodGet, op, nil, nil); body["status"] != "Succeeded" {
		t.Errorf("operation: %v", body)
	}
	if resp, _ := h.do(http.MethodPut, h.nsg+"/securityRules/A", ifNone, ruleBody("Inbound", 101)); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("create of an existing name: %d", resp.StatusCode)
	}
	resp, body := h.do(http.MethodPut, h.nsg+"/securityRules/b", ifNone, ruleBody("Inbound", 100))
	if resp.StatusCode != http.StatusBadRequest || code(body) != "SecurityRuleConflict" {
		t.Errorf("priority taken in the direction: %d %v", resp.StatusCode, body)
	}
	if resp, _ := h.do(http.MethodPut, h.nsg+"/securityRules/c", ifNone, ruleBody("Outbound", 100)); resp.StatusCode != http.StatusCreated {
		t.Errorf("same priority, other direction: %d", resp.StatusCode)
	}
	if resp, _ := h.do(http.MethodPut, h.nsg+"/securityRules/a", nil, ruleBody("Inbound", 100)); resp.StatusCode != http.StatusOK {
		t.Errorf("update in place: %d", resp.StatusCode)
	}
}

func TestDeleteAndEtags(t *testing.T) {
	h := start(t)
	e0 := h.srv.Etag(h.nsg)
	h.do(http.MethodPut, h.nsg+"/securityRules/a", nil, ruleBody("Inbound", 100))
	e1 := h.srv.Etag(h.nsg)
	if e1 == e0 {
		t.Error("a write did not change the etag")
	}
	_, rule := h.do(http.MethodGet, h.nsg+"/securityRules/a", nil, nil)
	if rule["etag"] != e1 {
		t.Errorf("rule etag %v, group etag %v", rule["etag"], e1)
	}
	if resp, _ := h.do(http.MethodDelete, h.nsg+"/securityRules/a", map[string]string{"If-Match": e0}, nil); resp.StatusCode != http.StatusPreconditionFailed {
		t.Errorf("delete with a stale etag: %d", resp.StatusCode)
	}
	resp, _ := h.do(http.MethodDelete, h.nsg+"/securityRules/a", map[string]string{"If-Match": e1}, nil)
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Azure-AsyncOperation") == "" {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if h.srv.Etag(h.nsg) == e1 {
		t.Error("a delete did not change the etag")
	}
	if resp, _ := h.do(http.MethodDelete, h.nsg+"/securityRules/a", nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete of a missing rule: %d", resp.StatusCode)
	}
	if resp, _ := h.do(http.MethodDelete, azurenetworkfake.NSGID("sub", "rg", "gone")+"/securityRules/a", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete in a missing group: %d", resp.StatusCode)
	}
}

func TestGroupIsFoundIgnoringCase(t *testing.T) {
	h := start(t)
	if resp, _ := h.do(http.MethodGet, strings.ToUpper(h.nsg), nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestControlsFireOnce(t *testing.T) {
	h := start(t)
	path := h.nsg + "/securityRules/a"
	put := func() (answer, map[string]any) { return h.do(http.MethodPut, path, nil, ruleBody("Inbound", 100)) }

	h.srv.Busy()
	if resp, body := put(); resp.StatusCode != http.StatusConflict || code(body) != "AnotherOperationInProgress" {
		t.Errorf("busy: %d %v", resp.StatusCode, body)
	}
	h.srv.Throttle()
	if resp, _ := put(); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("throttle: %d", resp.StatusCode)
	}
	h.srv.FailNext(http.MethodGet, http.StatusForbidden, "AuthorizationFailed")
	if resp, body := h.do(http.MethodGet, h.nsg, nil, nil); resp.StatusCode != http.StatusForbidden || code(body) != "AuthorizationFailed" {
		t.Errorf("fail next: %d %v", resp.StatusCode, body)
	}
	if resp, _ := h.do(http.MethodGet, h.nsg, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("the failure fired twice: %d", resp.StatusCode)
	}
	if resp, _ := put(); resp.StatusCode != http.StatusCreated {
		t.Errorf("after the controls: %d", resp.StatusCode)
	}

	h.srv.FailOperation("InvalidRequestFormat")
	resp, _ := h.do(http.MethodPut, h.nsg+"/securityRules/b", nil, ruleBody("Inbound", 101))
	op := strings.TrimPrefix(resp.Header.Get("Azure-AsyncOperation"), h.srv.URL)
	if _, body := h.do(http.MethodGet, op, nil, nil); body["status"] != "Failed" || code(body) != "InvalidRequestFormat" {
		t.Errorf("failed operation: %v", body)
	}
	if _, ok := h.srv.Rule(h.nsg + "/securityRules/b"); ok {
		t.Error("a failed operation applied the rule")
	}

	h.srv.SlowOperation()
	resp, _ = h.do(http.MethodPut, h.nsg+"/securityRules/b", nil, ruleBody("Inbound", 101))
	op = strings.TrimPrefix(resp.Header.Get("Azure-AsyncOperation"), h.srv.URL)
	if r, body := h.do(http.MethodGet, op, nil, nil); body["status"] != "InProgress" || r.Header.Get("Retry-After") == "" {
		t.Errorf("slow operation, first poll: %v", body)
	}
	if _, body := h.do(http.MethodGet, op, nil, nil); body["status"] != "Succeeded" {
		t.Errorf("slow operation, second poll: %v", body)
	}

	h.srv.LoseOperation()
	resp, _ = h.do(http.MethodPut, h.nsg+"/securityRules/b", nil, ruleBody("Inbound", 101))
	op = strings.TrimPrefix(resp.Header.Get("Azure-AsyncOperation"), h.srv.URL)
	if r, body := h.do(http.MethodGet, op, nil, nil); r.StatusCode != http.StatusNotFound || code(body) != "NotFound" {
		t.Errorf("lost operation: %d %v", r.StatusCode, body)
	}
	resp, _ = h.do(http.MethodPut, h.nsg+"/securityRules/b", nil, ruleBody("Inbound", 101))
	op = strings.TrimPrefix(resp.Header.Get("Azure-AsyncOperation"), h.srv.URL)
	if _, body := h.do(http.MethodGet, op, nil, nil); body["status"] != "Succeeded" {
		t.Errorf("the lost operation fired twice: %v", body)
	}

	ran := 0
	h.srv.BeforePut(func() {
		ran++
		h.srv.Seed(h.nsg, azurenetworkfake.Rule{Name: "other", Direction: "Inbound", Access: "Allow", Priority: 102})
	})
	if resp, body := h.do(http.MethodPut, h.nsg+"/securityRules/c", nil, ruleBody("Inbound", 102)); code(body) != "SecurityRuleConflict" {
		t.Errorf("competing writer: %d %v", resp.StatusCode, body)
	}
	h.do(http.MethodPut, h.nsg+"/securityRules/c", nil, ruleBody("Inbound", 103))
	if ran != 1 {
		t.Errorf("BeforePut ran %d times", ran)
	}

	h.srv.DropNextReply()
	req, _ := http.NewRequest(http.MethodPut, h.srv.URL+h.nsg+"/securityRules/d?api-version="+azurenetworkfake.APIVersion, strings.NewReader(`{"properties":{"priority":104,"direction":"Inbound","access":"Allow","protocol":"Tcp"}}`))
	req.Header.Set("Authorization", "Bearer "+token)
	if resp, err := h.hc.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Errorf("dropped reply: got an answer %d", resp.StatusCode)
	}
	if _, ok := h.srv.Rule(h.nsg + "/securityRules/d"); !ok {
		t.Error("the dropped write was not applied")
	}
	if resp, _ := h.do(http.MethodPut, h.nsg+"/securityRules/e", nil, ruleBody("Inbound", 105)); resp.StatusCode != http.StatusCreated {
		t.Errorf("the drop fired twice: %d", resp.StatusCode)
	}

	h.srv.SetState(h.nsg+"/securityRules/e", "Failed")
	if _, body := h.do(http.MethodGet, h.nsg+"/securityRules/e", nil, nil); body["properties"].(map[string]any)["provisioningState"] != "Failed" {
		t.Errorf("state: %v", body)
	}
}
