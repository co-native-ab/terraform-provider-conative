package network

import "testing"

// The text of an error answer leaves out the parts Azure did not send: no double space
// and no trailing colon.
func TestAPIErrorText(t *testing.T) {
	cases := []struct {
		name string
		err  APIError
		want string
	}{
		{"answer", APIError{Status: 400, Code: "InvalidRequestFormat", Message: "bad body"}, "Azure Resource Manager answered 400 InvalidRequestFormat: bad body"},
		{"answer without message", APIError{Status: 400, Code: "InvalidRequestFormat"}, "Azure Resource Manager answered 400 InvalidRequestFormat"},
		{"answer without code", APIError{Status: 500, Message: "try later"}, "Azure Resource Manager answered 500: try later"},
		{"bare answer", APIError{Status: 429}, "Azure Resource Manager answered 429"},
		{"poll", APIError{Status: 404, Code: "NotFound", Message: "no such operation", poll: true}, "Azure Resource Manager answered 404 NotFound to a poll of the operation: no such operation"},
		{"poll without code", APIError{Status: 404, Message: "no such operation", poll: true}, "Azure Resource Manager answered 404 to a poll of the operation: no such operation"},
		{"poll without message", APIError{Status: 404, Code: "NotFound", poll: true}, "Azure Resource Manager answered 404 NotFound to a poll of the operation"},
		{"bare poll", APIError{Status: 502, poll: true}, "Azure Resource Manager answered 502 to a poll of the operation"},
		{"failed operation", APIError{Code: "InternalServerError", Message: "boom"}, "the Azure Resource Manager operation failed with InternalServerError: boom"},
		{"failed operation without message", APIError{Code: "InternalServerError"}, "the Azure Resource Manager operation failed with InternalServerError"},
		{"failed operation without code", APIError{Message: "boom"}, "the Azure Resource Manager operation failed: boom"},
		{"bare failed operation", APIError{}, "the Azure Resource Manager operation failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.err.Error(); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
