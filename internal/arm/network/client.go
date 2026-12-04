// Package network is a small client for the parts of the Azure Resource Manager network
// API that the security rule resources use: reading a network security group, and
// reading, writing and deleting one of its security rules, waiting for the long-running
// operation each write starts. It makes no decisions; those belong to package nsgrule.
package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
)

const (
	// APIVersion is the version of the network API every request uses.
	APIVersion = "2024-07-01"

	maxResponse = 4 << 20

	// defaultPoll is the pause between two polls of an operation when Azure does not
	// say how long to wait; minPoll and maxPoll bound what Azure asks for.
	defaultPoll = 2 * time.Second
	minPoll     = time.Second
	maxPoll     = 10 * time.Second

	// transportAttempts bounds how often one request is sent when the connection fails
	// before an answer arrives. Every request the client sends can be repeated safely:
	// reads, the create-only write (a repeat answers 412), the unconditional update and
	// the deletes.
	transportAttempts = 3
	transportPause    = time.Second

	nsgTemplate  = "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/networkSecurityGroups/{nsg}"
	ruleTemplate = nsgTemplate + "/securityRules/{name}"
	pollTemplate = "{operation}"
)

// ErrNotFound is matched (with errors.Is) by an error for a 404 answer.
var ErrNotFound = errors.New("not found")

// APIError is an error answer of Resource Manager, or a long-running operation that
// ended without success. Status is 0 for a failed operation; Code then carries the
// operation's error code.
type APIError struct {
	Status  int
	Code    string
	Message string
	// poll is set for an error answer to a poll of an operation.
	poll bool
}

// Error leaves out the code and the message when the answer has none.
func (e *APIError) Error() string {
	var b strings.Builder
	if e.Status == 0 && !e.poll {
		b.WriteString("the Azure Resource Manager operation failed")
		if e.Code != "" {
			b.WriteString(" with " + e.Code)
		}
	} else {
		fmt.Fprintf(&b, "Azure Resource Manager answered %d", e.Status)
		if e.Code != "" {
			b.WriteString(" " + e.Code)
		}
		if e.poll {
			b.WriteString(" to a poll of the operation")
		}
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	return b.String()
}

// Is makes a 404 answer match ErrNotFound, unless it answered a poll of an operation:
// that 404 says nothing about the resource.
func (e *APIError) Is(target error) bool {
	return target == ErrNotFound && e.Status == http.StatusNotFound && !e.poll
}

// SubResource is a reference to another resource by ID.
type SubResource struct {
	ID string `json:"id"`
}

// RuleProperties are the properties of a security rule as the API spells them. Empty
// fields are left out of a write.
type RuleProperties struct {
	Priority                             int64         `json:"priority,omitempty"`
	Direction                            string        `json:"direction,omitempty"`
	Access                               string        `json:"access,omitempty"`
	Protocol                             string        `json:"protocol,omitempty"`
	Description                          string        `json:"description,omitempty"`
	SourcePortRange                      string        `json:"sourcePortRange,omitempty"`
	SourcePortRanges                     []string      `json:"sourcePortRanges,omitempty"`
	DestinationPortRange                 string        `json:"destinationPortRange,omitempty"`
	DestinationPortRanges                []string      `json:"destinationPortRanges,omitempty"`
	SourceAddressPrefix                  string        `json:"sourceAddressPrefix,omitempty"`
	SourceAddressPrefixes                []string      `json:"sourceAddressPrefixes,omitempty"`
	DestinationAddressPrefix             string        `json:"destinationAddressPrefix,omitempty"`
	DestinationAddressPrefixes           []string      `json:"destinationAddressPrefixes,omitempty"`
	SourceApplicationSecurityGroups      []SubResource `json:"sourceApplicationSecurityGroups,omitempty"`
	DestinationApplicationSecurityGroups []SubResource `json:"destinationApplicationSecurityGroups,omitempty"`
	// ProvisioningState is reported by Azure and never sent.
	ProvisioningState string `json:"provisioningState,omitempty"`
}

// Rule is a security rule as Azure reports it.
type Rule struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Etag       string         `json:"etag"`
	Properties RuleProperties `json:"properties"`
}

// NSG is a network security group as far as the provider needs it: its etag and its
// own security rules. The default rules Azure adds to every group are left out.
type NSG struct {
	ID    string
	Etag  string
	Rules []Rule
}

// Client talks to Resource Manager with one access token.
type Client struct {
	base  string
	host  string
	token string
	http  *http.Client
	sleep func(context.Context, time.Duration) error
}

// New returns a client for the Resource Manager endpoint at baseURL (https only).
func New(baseURL, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the Resource Manager URL must be an https URL")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{base: "https://" + u.Host, host: u.Host, token: token, http: hc, sleep: Sleep}, nil
}

// SetSleep replaces the function the client waits with between polls of an operation
// and between repeats of a request whose connection failed. Tests use it so that they
// never wait.
func (c *Client) SetSleep(f func(context.Context, time.Duration) error) { c.sleep = f }

// Sleep waits for d or until ctx is done.
func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// escapePath escapes every segment of a resource ID for use as a URL path.
func escapePath(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

type response struct {
	status int
	header http.Header
	body   []byte
	// unanswered is set when a send of the request ended without an answer, so that
	// Azure may have applied it. do sets it on a failed request too.
	unanswered bool
}

// do sends one request to rawURL. headers are the only conditional headers it sends.
func (c *Client) do(ctx context.Context, method, rawURL, template string, headers map[string]string, body any) (response, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return response{}, err
		}
		payload = b
	}
	unanswered := false
	for attempt := 1; ; attempt++ {
		r, err := c.send(ctx, method, rawURL, template, headers, payload)
		var transport *transportError
		if errors.As(err, &transport) {
			unanswered = true
		}
		r.unanswered = unanswered
		if transport == nil || ctx.Err() != nil || attempt == transportAttempts {
			return r, err
		}
		tflog.Debug(ctx, "resource manager request failed before an answer; sending it again", map[string]any{"method": method, "path": template, "attempt": attempt})
		if serr := c.sleep(ctx, transportPause); serr != nil {
			return r, fmt.Errorf("%w (after: %w)", serr, err)
		}
	}
}

type transportError struct{ err error }

func (e *transportError) Error() string {
	return "cannot reach Azure Resource Manager: " + e.err.Error()
}
func (e *transportError) Unwrap() error { return e.err }

func (c *Client) send(ctx context.Context, method, rawURL, template string, headers map[string]string, payload []byte) (response, error) {
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return response{}, &transportError{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	fields := map[string]any{"method": method, "path": template, "status": resp.StatusCode}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		tflog.Debug(ctx, "resource manager request", fields)
		return response{}, &transportError{err: fmt.Errorf("cannot read the answer: %w", err)}
	}
	out := response{status: resp.StatusCode, header: resp.Header, body: data}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ae := apiError(resp.StatusCode, data)
		// The code tells a lost race for a priority from a rejected rule; both answer 400.
		fields["code"] = ae.Code
		tflog.Debug(ctx, "resource manager request", fields)
		return out, ae
	}
	tflog.Debug(ctx, "resource manager request", fields)
	return out, nil
}

func apiError(status int, data []byte) *APIError {
	var e struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	_ = json.Unmarshal(data, &e)
	return &APIError{Status: status, Code: e.Error.Code, Message: e.Error.Message}
}

func (c *Client) resourceURL(id string) string {
	return c.base + escapePath(id) + "?api-version=" + APIVersion
}

// GetNSG reads a network security group; ErrNotFound when it does not exist.
func (c *Client) GetNSG(ctx context.Context, nsgID string) (NSG, error) {
	r, err := c.do(ctx, http.MethodGet, c.resourceURL(nsgID), nsgTemplate, nil, nil)
	if err != nil {
		return NSG{}, err
	}
	var out struct {
		ID         string `json:"id"`
		Etag       string `json:"etag"`
		Properties struct {
			SecurityRules []Rule `json:"securityRules"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(r.body, &out); err != nil {
		return NSG{}, fmt.Errorf("cannot understand the answer of Azure Resource Manager: %w", err)
	}
	return NSG{ID: out.ID, Etag: out.Etag, Rules: out.Properties.SecurityRules}, nil
}

// GetRule reads a security rule; ErrNotFound when it or its group does not exist.
func (c *Client) GetRule(ctx context.Context, ruleID string) (Rule, error) {
	r, err := c.do(ctx, http.MethodGet, c.resourceURL(ruleID), ruleTemplate, nil, nil)
	if err != nil {
		return Rule{}, err
	}
	var out Rule
	if err := json.Unmarshal(r.body, &out); err != nil {
		return Rule{}, fmt.Errorf("cannot understand the answer of Azure Resource Manager: %w", err)
	}
	return out, nil
}

type ruleBody struct {
	Properties RuleProperties `json:"properties"`
}

// CreateRule writes a rule only if no rule of that name exists (If-None-Match: *), and
// waits for the operation to finish. When it fails, mayExist reports whether this call
// may have created the rule all the same: Azure accepted the write and its operation
// did not end well, a send of the write got no answer, or the answer is a server error
// (500 and above), which can follow a write that was applied. Any other error answer
// to a write that was sent once leaves nothing behind, and mayExist is false.
func (c *Client) CreateRule(ctx context.Context, ruleID string, p RuleProperties) (mayExist bool, err error) {
	p.ProvisioningState = ""
	r, err := c.do(ctx, http.MethodPut, c.resourceURL(ruleID), ruleTemplate, map[string]string{"If-None-Match": "*"}, ruleBody{p})
	if err != nil {
		return r.unanswered || r.status >= http.StatusInternalServerError, err
	}
	return true, c.wait(ctx, r)
}

// PutRule writes a rule unconditionally and waits for the operation to finish.
func (c *Client) PutRule(ctx context.Context, ruleID string, p RuleProperties) error {
	p.ProvisioningState = ""
	r, err := c.do(ctx, http.MethodPut, c.resourceURL(ruleID), ruleTemplate, nil, ruleBody{p})
	if err != nil {
		return err
	}
	return c.wait(ctx, r)
}

// DeleteRule deletes a rule and waits for the operation to finish. With ifMatch set,
// the delete happens only while the etag is that value. It reports whether Azure had a
// rule to delete: a missing rule answers 204 and returns false with no error, while a
// missing group answers 404 and returns an error matching ErrNotFound. A 404 to a poll
// of the delete's operation does not match ErrNotFound.
func (c *Client) DeleteRule(ctx context.Context, ruleID, ifMatch string) (bool, error) {
	var headers map[string]string
	if ifMatch != "" {
		headers = map[string]string{"If-Match": ifMatch}
	}
	r, err := c.do(ctx, http.MethodDelete, c.resourceURL(ruleID), ruleTemplate, headers, nil)
	if err != nil {
		return false, err
	}
	if r.status == http.StatusNoContent {
		return false, nil
	}
	return true, c.wait(ctx, r)
}

// wait follows the long-running operation a write answered with, if any, until it
// ends. A failed or cancelled operation becomes an APIError with status 0.
func (c *Client) wait(ctx context.Context, r response) error {
	pollURL, location := r.header.Get("Azure-AsyncOperation"), false
	if pollURL == "" && (r.status == http.StatusCreated || r.status == http.StatusAccepted) {
		pollURL, location = r.header.Get("Location"), true
	}
	if pollURL == "" {
		return nil
	}
	if err := c.checkPollURL(pollURL); err != nil {
		return err
	}
	pause := retryAfter(r.header)
	for {
		if err := c.sleep(ctx, pause); err != nil {
			return err
		}
		p, err := c.do(ctx, http.MethodGet, pollURL, pollTemplate, nil, nil)
		if err != nil {
			var ae *APIError
			if errors.As(err, &ae) {
				ae.poll = true
			}
			return err
		}
		pause = retryAfter(p.header)
		if location {
			if p.status != http.StatusAccepted {
				return nil
			}
			continue
		}
		var op struct {
			Status string `json:"status"`
			Error  struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(p.body, &op); err != nil {
			return fmt.Errorf("cannot understand the operation status: %w", err)
		}
		switch {
		case strings.EqualFold(op.Status, "Succeeded"):
			return nil
		case strings.EqualFold(op.Status, "Failed"), strings.EqualFold(op.Status, "Canceled"):
			code := op.Error.Code
			if code == "" {
				code = op.Status
			}
			return &APIError{Code: code, Message: op.Error.Message}
		}
	}
}

// checkPollURL refuses an operation URL on another scheme or host, so that the token
// is never sent anywhere but the Resource Manager endpoint.
func (c *Client) checkPollURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, c.host) {
		return fmt.Errorf("the operation URL in the answer of Azure Resource Manager is not on the Resource Manager host; it was not followed")
	}
	return nil
}

// retryAfter reads the pause Azure asks for, in seconds, between minPoll and maxPoll;
// defaultPoll when the header is missing, negative or not a number.
func retryAfter(h http.Header) time.Duration {
	s, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || s < 0 {
		return defaultPoll
	}
	return max(minPoll, min(time.Duration(s)*time.Second, maxPoll))
}
