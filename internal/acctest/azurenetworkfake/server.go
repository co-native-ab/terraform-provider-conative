// Package azurenetworkfake is an in-repository fake of the Azure Resource Manager network
// API for network security groups and their security rules: conditional writes, one
// etag per group that changes on every write, priorities unique per direction,
// long-running operations, a request journal and one-shot controls that make the next
// request fail in a chosen way.
package azurenetworkfake

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest/fakehttp"
)

// APIVersion is the only api-version the fake accepts.
const APIVersion = "2024-07-01"

// Rule is a security rule as tests seed and inspect it.
type Rule struct {
	Name      string
	Direction string
	Access    string
	Priority  int64
	// State is the provisioning state; empty means Succeeded.
	State string
	// Properties are the other properties as the API spells them, for example
	// "protocol" or "destinationPortRange".
	Properties map[string]any
}

type nsg struct {
	id    string
	etag  int
	rules []*Rule
}

type failure struct {
	method string
	status int
	code   string
}

type operation struct {
	code string
	slow bool
	lost bool
}

// Server is the fake.
type Server struct {
	*fakehttp.Server
	Journal *fakehttp.Journal

	token string

	mu        sync.Mutex
	nsgs      map[string]*nsg
	etagSeq   int
	ops       map[string]*operation
	opSeq     int
	failNext  []failure
	busy      int
	throttle  bool
	drop      bool
	beforePut func()
	failOp    string
	leaveOp   string
	slowOp    bool
	loseOp    bool
	delays    map[string]time.Duration
}

// Start serves the fake over HTTPS. Only requests with the bearer token are accepted.
func Start(cert tls.Certificate, token string) *Server {
	s := &Server{Journal: &fakehttp.Journal{}, token: token, nsgs: map[string]*nsg{}, ops: map[string]*operation{}}
	s.Server = fakehttp.StartTLS(http.HandlerFunc(s.handle), cert)
	return s
}

func key(sub, rg, name string) string { return strings.ToLower(sub + "/" + rg + "/" + name) }

// NSGID returns the ID of a group in its canonical spelling.
func NSGID(sub, rg, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Network/networkSecurityGroups/" + name
}

// AddNSG registers an empty network security group (once) and returns its ID.
func (s *Server) AddNSG(sub, rg, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := NSGID(sub, rg, name)
	if _, ok := s.nsgs[key(sub, rg, name)]; !ok {
		s.etagSeq++
		s.nsgs[key(sub, rg, name)] = &nsg{id: id, etag: s.etagSeq}
	}
	return id
}

// RemoveNSG deletes a group and its rules, as someone outside Terraform would.
func (s *Server) RemoveNSG(nsgID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := idKey(nsgID); ok {
		delete(s.nsgs, k)
	}
}

// idKey returns the map key of a group from a group or rule ID.
func idKey(id string) (string, bool) {
	segs := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(segs) < 8 {
		return "", false
	}
	return key(segs[1], segs[3], segs[7]), true
}

func (s *Server) lookup(id string) *nsg {
	k, ok := idKey(id)
	if !ok {
		return nil
	}
	return s.nsgs[k]
}

func (s *Server) bump(n *nsg) { s.etagSeq++; n.etag = s.etagSeq }

func etag(n *nsg) string { return fmt.Sprintf("W/\"%08d-0000-4000-8000-000000000000\"", n.etag) }

func find(n *nsg, name string) (int, *Rule) {
	for i, r := range n.rules {
		if strings.EqualFold(r.Name, name) {
			return i, r
		}
	}
	return -1, nil
}

// Seed adds or replaces a rule from outside the provider, without any of the API's
// checks, and changes the group's etag.
func (s *Server) Seed(nsgID string, r Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.lookup(nsgID)
	if n == nil {
		panic("azurenetworkfake: Seed into an unknown group " + nsgID)
	}
	c := r
	c.Properties = maps.Clone(r.Properties)
	if i, _ := find(n, r.Name); i >= 0 {
		n.rules[i] = &c
	} else {
		n.rules = append(n.rules, &c)
	}
	s.bump(n)
}

// Delete removes a rule from outside the provider.
func (s *Server) Delete(ruleID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.lookup(ruleID)
	if n == nil {
		return
	}
	if i, _ := find(n, ruleName(ruleID)); i >= 0 {
		n.rules = append(n.rules[:i], n.rules[i+1:]...)
		s.bump(n)
	}
}

// Edit changes a rule from outside the provider.
func (s *Server) Edit(ruleID string, edit func(*Rule)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.lookup(ruleID); n != nil {
		if _, r := find(n, ruleName(ruleID)); r != nil {
			edit(r)
			s.bump(n)
		}
	}
}

func ruleName(ruleID string) string { return ruleID[strings.LastIndex(ruleID, "/")+1:] }

// SetState sets a rule's provisioning state.
func (s *Server) SetState(ruleID, state string) { s.Edit(ruleID, func(r *Rule) { r.State = state }) }

// Rules returns copies of the rules of a group.
func (s *Server) Rules(nsgID string) []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.lookup(nsgID)
	if n == nil {
		return nil
	}
	out := make([]Rule, 0, len(n.rules))
	for _, r := range n.rules {
		c := *r
		c.Properties = maps.Clone(r.Properties)
		out = append(out, c)
	}
	return out
}

// Rule returns a copy of one rule.
func (s *Server) Rule(ruleID string) (Rule, bool) {
	for _, r := range s.Rules(ruleID) {
		if strings.EqualFold(r.Name, ruleName(ruleID)) {
			return r, true
		}
	}
	return Rule{}, false
}

// Etag returns the current etag of a group.
func (s *Server) Etag(nsgID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.lookup(nsgID); n != nil {
		return etag(n)
	}
	return ""
}

// FailNext makes the next request with the method (to a group or rule) answer the
// status and error code.
func (s *Server) FailNext(method string, status int, code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext = append(s.failNext, failure{method: method, status: status, code: code})
}

// Busy makes the next write answer 409 AnotherOperationInProgress. Each call adds one
// such answer, so n calls make the next n writes answer it.
func (s *Server) Busy() { s.mu.Lock(); s.busy++; s.mu.Unlock() }

// Throttle makes the next write answer 429.
func (s *Server) Throttle() { s.mu.Lock(); s.throttle = true; s.mu.Unlock() }

// DropNextReply makes the next PUT apply and then close the connection without an
// answer.
func (s *Server) DropNextReply() { s.mu.Lock(); s.drop = true; s.mu.Unlock() }

// BeforePut runs f before the next PUT is applied, as a competing writer would.
func (s *Server) BeforePut(f func()) { s.mu.Lock(); s.beforePut = f; s.mu.Unlock() }

// FailOperation makes the next write apply nothing and start an operation that ends
// Failed with the code.
func (s *Server) FailOperation(code string) { s.mu.Lock(); s.failOp = code; s.mu.Unlock() }

// LeaveFailed makes the next write apply, leave the rule in the Failed state, and start
// an operation that ends Failed with the code.
func (s *Server) LeaveFailed(code string) { s.mu.Lock(); s.leaveOp = code; s.mu.Unlock() }

// SlowOperation makes the next operation answer InProgress, with Retry-After, on its
// first poll.
func (s *Server) SlowOperation() { s.mu.Lock(); s.slowOp = true; s.mu.Unlock() }

// LoseOperation makes the next operation answer 404 on every poll, as an operation
// Azure no longer knows would.
func (s *Server) LoseOperation() { s.mu.Lock(); s.loseOp = true; s.mu.Unlock() }

// Delay makes every request with the method wait for d before it is handled, as a slow
// network would. A zero d removes the delay.
func (s *Server) Delay(method string, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.delays == nil {
		s.delays = map[string]time.Duration{}
	}
	s.delays[method] = d
}

// Reset removes every group and clears every control.
func (s *Server) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nsgs = map[string]*nsg{}
	s.failNext, s.busy, s.throttle, s.drop, s.beforePut, s.failOp, s.slowOp, s.loseOp = nil, 0, false, false, nil, "", false, false
	s.delays, s.leaveOp = nil, ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

var keywords = map[int]string{0: "subscriptions", 2: "resourceGroups", 4: "providers", 5: "Microsoft.Network", 6: "networkSecurityGroups"}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.Journal.RecordRequest(r, r.Method != http.MethodGet)
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		apiError(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "the access token is not accepted")
		return
	}
	if v := r.URL.Query().Get("api-version"); v != APIVersion {
		apiError(w, http.StatusBadRequest, "InvalidApiVersionParameter", fmt.Sprintf("the api-version %q is not supported", v))
		return
	}
	if id, ok := strings.CutPrefix(r.URL.Path, "/operations/"); ok && r.Method == http.MethodGet {
		s.operation(w, id)
		return
	}
	segs := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	valid := len(segs) == 8 || (len(segs) == 10 && strings.EqualFold(segs[8], "securityRules"))
	for i, kw := range keywords {
		valid = valid && strings.EqualFold(segs[i], kw)
	}
	if !valid {
		apiError(w, http.StatusNotFound, "NotFound", "unknown path")
		return
	}
	s.mu.Lock()
	delay := s.delays[r.Method]
	s.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if r.Method == http.MethodPut {
		s.mu.Lock()
		f := s.beforePut
		s.beforePut = nil
		s.mu.Unlock()
		if f != nil {
			f()
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, f := range s.failNext {
		if f.method == r.Method {
			s.failNext = append(s.failNext[:i], s.failNext[i+1:]...)
			apiError(w, f.status, f.code, "failure injected by the test")
			return
		}
	}
	if r.Method != http.MethodGet && s.busy > 0 {
		s.busy--
		apiError(w, http.StatusConflict, "AnotherOperationInProgress", "another operation is in progress on the network security group")
		return
	}
	if r.Method != http.MethodGet && s.throttle {
		s.throttle = false
		w.Header().Set("Retry-After", "1")
		apiError(w, http.StatusTooManyRequests, "TooManyRequests", "too many requests")
		return
	}
	n := s.nsgs[key(segs[1], segs[3], segs[7])]
	if n == nil {
		apiError(w, http.StatusNotFound, "ResourceNotFound", "the network security group was not found")
		return
	}
	if len(segs) == 8 {
		if r.Method != http.MethodGet {
			apiError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the fake only reads groups")
			return
		}
		writeJSON(w, http.StatusOK, s.nsgJSON(n))
		return
	}
	switch r.Method {
	case http.MethodGet:
		_, rule := find(n, segs[9])
		if rule == nil {
			apiError(w, http.StatusNotFound, "NotFound", "the security rule was not found")
			return
		}
		writeJSON(w, http.StatusOK, s.ruleJSON(n, rule))
	case http.MethodPut:
		s.put(w, r, n, segs[9])
	case http.MethodDelete:
		s.delete(w, r, n, segs[9])
	default:
		apiError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported method")
	}
}

func (s *Server) newOperation(w http.ResponseWriter, r *http.Request, code string) {
	s.opSeq++
	id := strconv.Itoa(s.opSeq)
	s.ops[id] = &operation{code: code, slow: s.slowOp, lost: s.loseOp}
	s.slowOp, s.loseOp = false, false
	w.Header().Set("Azure-AsyncOperation", "https://"+r.Host+"/operations/"+id+"?api-version="+APIVersion)
}

func (s *Server) put(w http.ResponseWriter, r *http.Request, n *nsg, name string) {
	_, existing := find(n, name)
	if r.Header.Get("If-None-Match") == "*" && existing != nil {
		apiError(w, http.StatusPreconditionFailed, "PreconditionFailed", "a security rule with this name exists")
		return
	}
	if m := r.Header.Get("If-Match"); m != "" && (existing == nil || m != etag(n)) {
		apiError(w, http.StatusPreconditionFailed, "PreconditionFailed", "the etag does not match")
		return
	}
	var body struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Properties == nil {
		apiError(w, http.StatusBadRequest, "InvalidRequestFormat", "the body is not a security rule")
		return
	}
	props := body.Properties
	prio, _ := props["priority"].(float64)
	dir, _ := props["direction"].(string)
	access, _ := props["access"].(string)
	if prio < 100 || prio > 4096 || (dir != "Inbound" && dir != "Outbound") || (access != "Allow" && access != "Deny") || props["protocol"] == nil {
		apiError(w, http.StatusBadRequest, "InvalidRequestFormat", "priority, direction, access and protocol are required")
		return
	}
	for _, o := range n.rules {
		if o != existing && strings.EqualFold(o.Direction, dir) && o.Priority == int64(prio) {
			apiError(w, http.StatusBadRequest, "SecurityRuleConflict",
				fmt.Sprintf("Security rule %s conflicts with rule %s. Rules cannot have the same Priority and Direction.", name, o.Name))
			return
		}
	}
	status := http.StatusOK
	if existing == nil {
		status = http.StatusCreated
	}
	if s.failOp != "" {
		code := s.failOp
		s.failOp = ""
		s.newOperation(w, r, code)
		writeJSON(w, status, map[string]any{"name": name, "properties": props})
		return
	}
	for _, k := range []string{"priority", "direction", "access", "provisioningState"} {
		delete(props, k)
	}
	if existing == nil {
		existing = &Rule{Name: name}
		n.rules = append(n.rules, existing)
	}
	existing.Direction, existing.Access, existing.Priority, existing.State, existing.Properties = dir, access, int64(prio), "Succeeded", props
	s.bump(n)
	if s.drop {
		s.drop = false
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
	}
	code := s.leaveOp
	if code != "" {
		s.leaveOp, existing.State = "", "Failed"
	}
	s.newOperation(w, r, code)
	writeJSON(w, status, s.ruleJSON(n, existing))
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request, n *nsg, name string) {
	i, existing := find(n, name)
	if existing == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if m := r.Header.Get("If-Match"); m != "" && m != etag(n) {
		apiError(w, http.StatusPreconditionFailed, "PreconditionFailed", "the etag does not match")
		return
	}
	n.rules = append(n.rules[:i], n.rules[i+1:]...)
	s.bump(n)
	s.newOperation(w, r, "")
	w.Header().Set("Location", w.Header().Get("Azure-AsyncOperation"))
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) operation(w http.ResponseWriter, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op := s.ops[id]
	switch {
	case op == nil || op.lost:
		apiError(w, http.StatusNotFound, "NotFound", "no such operation")
	case op.slow:
		op.slow = false
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusOK, map[string]any{"status": "InProgress"})
	case op.code != "":
		writeJSON(w, http.StatusOK, map[string]any{"status": "Failed", "error": map[string]string{"code": op.code, "message": "the operation failed (test control)"}})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"status": "Succeeded"})
	}
}

func (s *Server) ruleJSON(n *nsg, r *Rule) map[string]any {
	props := maps.Clone(r.Properties)
	if props == nil {
		props = map[string]any{}
	}
	state := r.State
	if state == "" {
		state = "Succeeded"
	}
	props["priority"], props["direction"], props["access"], props["provisioningState"] = r.Priority, r.Direction, r.Access, state
	return map[string]any{
		"id": n.id + "/securityRules/" + r.Name, "name": r.Name, "etag": etag(n),
		"type": "Microsoft.Network/networkSecurityGroups/securityRules", "properties": props,
	}
}

func (s *Server) nsgJSON(n *nsg) map[string]any {
	rules := make([]map[string]any, 0, len(n.rules))
	for _, r := range n.rules {
		rules = append(rules, s.ruleJSON(n, r))
	}
	var defaults []map[string]any
	for i, d := range []string{"Inbound", "Outbound"} {
		defaults = append(defaults, s.ruleJSON(n, &Rule{
			Name: "DenyAll" + d, Direction: d, Access: "Deny", Priority: int64(65500 + i),
			Properties: map[string]any{"protocol": "*", "sourcePortRange": "*", "destinationPortRange": "*", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*"},
		}))
	}
	return map[string]any{
		"id": n.id, "name": n.id[strings.LastIndex(n.id, "/")+1:], "etag": etag(n),
		"properties": map[string]any{"securityRules": rules, "defaultSecurityRules": defaults},
	}
}
