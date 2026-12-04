package nsgrule

import (
	"strings"
	"testing"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

// liveRule is a rule of the snapshot: a copy of the wanted body with the given name,
// direction, access, priority and state.
func liveRule(name, dir, access string, priority int64, state string) network.Rule {
	p := baseProps()
	p.Direction, p.Access, p.Priority, p.ProvisioningState = dir, access, priority, state
	return network.Rule{Name: name, Etag: `W/"7"`, Properties: p}
}

func wanted(dir Direction) Body {
	p := baseProps()
	p.Direction, p.Access = string(dir), "Allow"
	return BodyOf(p)
}

func other(d Direction) string {
	if d == Inbound {
		return "Outbound"
	}
	return "Inbound"
}

func TestDecide(t *testing.T) {
	for _, dir := range []Direction{Inbound, Outbound} {
		d := string(dir)
		o := other(dir)
		lower := strings.ToLower(d)
		cases := []struct {
			name     string
			rules    []network.Rule
			kind     ActionKind
			priority int64
			etag     string
			errKind  Kind
			errText  string
		}{
			{"empty group", nil, ActCreate, 100, "", 0, ""},
			{"lowest free", []network.Rule{liveRule("a", d, "Allow", 100, "Succeeded"), liveRule("b", d, "Allow", 102, "Succeeded")}, ActCreate, 101, "", 0, ""},
			{"other direction does not count", []network.Rule{liveRule("a", o, "Allow", 100, "Succeeded")}, ActCreate, 100, "", 0, ""},
			{"rules outside the range do not block", []network.Rule{liveRule("a", d, "Allow", 99, "Succeeded"), liveRule("low", d, "Deny", 99, "Succeeded"), liveRule("z", d, "Deny", 4095, "Succeeded"), liveRule("y", d, "Deny", 4096, "Succeeded")}, ActCreate, 100, "", 0, ""},
			{
				"deny of this direction in range", []network.Rule{liveRule("block", d, "Deny", 2000, "Succeeded")},
				ActFail, 0, "", KindPriority, "the " + lower + ` Deny rule "block" at priority 2000`,
			},
			{"deny at the lower bound", []network.Rule{liveRule("block", d, "Deny", 100, "Succeeded")}, ActFail, 0, "", KindPriority, "priority 100"},
			{"deny at the upper bound", []network.Rule{liveRule("block", d, "Deny", 4094, "Succeeded")}, ActFail, 0, "", KindPriority, "priority 4094"},
			{"deny of the other direction does not block", []network.Rule{liveRule("block", o, "Deny", 200, "Succeeded")}, ActCreate, 100, "", 0, ""},
			{
				"deny check runs before the same-name check",
				[]network.Rule{liveRule("web", d, "Allow", 300, "Succeeded"), liveRule("block", d, "Deny", 2000, "Succeeded")},
				ActFail, 0, "", KindPriority, "Deny",
			},
			{"same name, other direction", []network.Rule{liveRule("WEB", o, "Allow", 300, "Succeeded")}, ActFail, 0, "", KindNameTaken, "rule exists but is not an " + lower + " Allow rule"},
			{"same name, deny outside the range", []network.Rule{liveRule("web", d, "Deny", 4095, "Succeeded")}, ActFail, 0, "", KindNameTaken, "rule exists but is not an " + lower + " Allow rule"},
			{"same name, different body", []network.Rule{func() network.Rule {
				r := liveRule("Web", d, "Allow", 300, "Succeeded")
				r.Properties.Protocol = "Udp"
				return r
			}()}, ActFail, 0, "", KindNameTaken, `a different rule named "Web" already exists`},
			{"same name, same body, succeeded", []network.Rule{liveRule("Web", d, "Allow", 300, "Succeeded")}, ActAdopt, 300, "", 0, ""},
			{"same name, same body, failed without etag", []network.Rule{func() network.Rule { r := liveRule("web", d, "Allow", 300, "Failed"); r.Etag = ""; return r }()}, ActFail, 0, "", KindOther, "no etag"},
			{"same name, same body, failed", []network.Rule{liveRule("web", d, "Allow", 300, "Failed")}, ActDeleteFailed, 0, `W/"7"`, 0, ""},
			{"same name, same body, updating", []network.Rule{liveRule("web", d, "Allow", 300, "Updating")}, ActWait, 0, "", 0, ""},
			{"same name, same body, deleting", []network.Rule{liveRule("web", d, "Allow", 300, "Deleting")}, ActWait, 0, "", 0, ""},
			{"full", fullRange(d), ActFail, 0, "", KindPriority, "no free " + lower + " priority"},
			{"full but the other direction is free", fullRange(o), ActCreate, 100, "", 0, ""},
			{"last free priority", fullRange(d)[1:], ActCreate, 100, "", 0, ""},
			{"top free priority", fullRange(d)[:len(fullRange(d))-1], ActCreate, 4094, "", 0, ""},
		}
		for _, c := range cases {
			t.Run(d+"/"+c.name+"/not written by the claim", func(t *testing.T) {
				a := Decide(network.NSG{Rules: c.rules}, "web", wanted(dir), dir, nil)
				// A rule of the wanted name and body is the claim's own only when a write of
				// the claim may have created it.
				if !strings.HasPrefix(c.name, "same name, same body") {
					if a.Kind != c.kind {
						t.Fatalf("action = %v (%v), want %v", a.Kind, a.Err, c.kind)
					}
					return
				}
				if a.Kind != ActFail || a.Err.Kind != KindNameTaken || !strings.Contains(a.Err.Error(), "this resource did not create it") {
					t.Fatalf("action = %v (%v), want a refusal to take a rule the claim did not write", a.Kind, a.Err)
				}
				if state := c.rules[0].Properties.ProvisioningState; !strings.Contains(a.Err.Error(), "provisioning state "+state) {
					t.Errorf("error %q does not name the state %s", a.Err.Error(), state)
				}
			})
			t.Run(d+"/"+c.name+"/written at another priority", func(t *testing.T) {
				if !strings.HasPrefix(c.name, "same name, same body") {
					return
				}
				a := Decide(network.NSG{Rules: c.rules}, "web", wanted(dir), dir, Written{301: true})
				if a.Kind != ActFail || a.Err.Kind != KindNameTaken {
					t.Fatalf("action = %v (%v), want a refusal: the claim wrote at 301, the rule is at 300", a.Kind, a.Err)
				}
			})
			t.Run(d+"/"+c.name, func(t *testing.T) {
				a := Decide(network.NSG{Rules: c.rules}, "web", wanted(dir), dir, Written{300: true})
				if a.Kind != c.kind {
					t.Fatalf("action = %v (%v), want %v", a.Kind, a.Err, c.kind)
				}
				switch a.Kind {
				case ActCreate, ActAdopt:
					if a.Priority != c.priority {
						t.Errorf("priority = %d, want %d", a.Priority, c.priority)
					}
				case ActDeleteFailed:
					if a.Etag != c.etag {
						t.Errorf("etag = %q, want %q", a.Etag, c.etag)
					}
				case ActFail:
					if a.Err == nil || a.Err.Kind != c.errKind {
						t.Fatalf("error = %#v, want kind %v", a.Err, c.errKind)
					}
					if !strings.Contains(a.Err.Error(), c.errText) {
						t.Errorf("error %q does not contain %q", a.Err.Error(), c.errText)
					}
				}
			})
		}
	}
}

func fullRange(dir string) []network.Rule {
	var out []network.Rule
	for p := int64(100); p <= 4094; p++ {
		out = append(out, liveRule("r"+strings.Repeat("x", int(p%3)), dir, "Allow", p, "Succeeded"))
	}
	return out
}
