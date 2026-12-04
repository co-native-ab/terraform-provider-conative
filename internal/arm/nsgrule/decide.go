package nsgrule

import (
	"errors"
	"fmt"
	"strings"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

// Direction is the direction of the rules a resource manages.
type Direction string

const (
	// Inbound rules.
	Inbound Direction = "Inbound"
	// Outbound rules.
	Outbound Direction = "Outbound"
)

// Lower returns the direction as a word in a sentence: "inbound" or "outbound".
func (d Direction) Lower() string { return strings.ToLower(string(d)) }

// Is reports whether a direction as Azure spells it is this one.
func (d Direction) Is(s string) bool { return strings.EqualFold(s, string(d)) }

const (
	// MinPriority and MaxPriority bound the priorities a claim takes and the Deny rules
	// it refuses to run beside.
	MinPriority = 100
	MaxPriority = 4094
)

// ActionKind is what one claim attempt does.
type ActionKind int

const (
	// ActFail ends the claim with Action.Err.
	ActFail ActionKind = iota
	// ActAdopt takes the identical rule a write of this claim created, at
	// Action.Priority.
	ActAdopt
	// ActDeleteFailed deletes the rule a write of this claim left in the Failed state
	// while its etag is Action.Etag, then reads again.
	ActDeleteFailed
	// ActWait waits for the rule a write of this claim created to leave a transitional
	// state, then reads again.
	ActWait
	// ActCreate writes the rule, create-only, at Action.Priority.
	ActCreate
)

// Written is the set of priorities at which writes of one claim may have created its
// rule.
type Written map[int64]bool

// Action is the decision of one claim attempt.
type Action struct {
	Kind     ActionKind
	Priority int64
	Etag     string
	// State is the provisioning state of the same-name rule for ActWait.
	State string
	Err   *ClaimError
}

func fail(kind Kind, format string, args ...any) Action {
	return Action{Kind: ActFail, Err: &ClaimError{Kind: kind, Err: fmt.Errorf(format, args...)}}
}

// IsAllow reports whether a rule is an Allow rule of the direction.
func IsAllow(r network.RuleProperties, dir Direction) bool {
	return dir.Is(r.Direction) && strings.EqualFold(r.Access, "Allow")
}

// Decide returns what one claim attempt does for the rule name with body want, from a
// fresh snapshot of the group. The checks run in a fixed order: a Deny rule of the
// direction in the claim range, then a rule of the same name, then the lowest free
// priority.
//
// wrote holds the priorities of the earlier writes of this claim that may have created
// the rule. Only a rule of the same name at one of them is this claim's to adopt, wait
// for or delete. Any other rule of the name belongs to someone else, whatever its
// body: another resource instance may be about to delete it, or another configuration
// may manage it.
func Decide(nsg network.NSG, name string, want Body, dir Direction, wrote Written) Action {
	if deny, ok := lowestDeny(nsg.Rules, dir); ok {
		return fail(KindPriority,
			"the %s Deny rule %q at priority %d would override any Allow rule added after it; "+
				"Allow rules are claimed only when every %s Deny rule has a priority above %d",
			dir.Lower(), deny.Name, deny.Properties.Priority, dir.Lower(), MaxPriority)
	}
	for _, r := range nsg.Rules {
		if !strings.EqualFold(r.Name, name) {
			continue
		}
		return decideSameName(r, want, dir, wrote)
	}
	used := map[int64]bool{}
	for _, r := range nsg.Rules {
		if dir.Is(r.Properties.Direction) {
			used[r.Properties.Priority] = true
		}
	}
	for p := int64(MinPriority); p <= MaxPriority; p++ {
		if !used[p] {
			return Action{Kind: ActCreate, Priority: p}
		}
	}
	return fail(KindPriority, "no free %s priority from %d to %d in the network security group", dir.Lower(), MinPriority, MaxPriority)
}

func lowestDeny(rules []network.Rule, dir Direction) (network.Rule, bool) {
	var found network.Rule
	ok := false
	for _, r := range rules {
		p := r.Properties
		if !dir.Is(p.Direction) || !strings.EqualFold(p.Access, "Deny") || p.Priority < MinPriority || p.Priority > MaxPriority {
			continue
		}
		if !ok || p.Priority < found.Properties.Priority {
			found, ok = r, true
		}
	}
	return found, ok
}

func decideSameName(r network.Rule, want Body, dir Direction, wrote Written) Action {
	p := r.Properties
	switch {
	case !IsAllow(p, dir):
		return fail(KindNameTaken, "rule exists but is not an %s Allow rule: %q is an %s %s rule", dir.Lower(), r.Name, p.Direction, p.Access)
	case !BodyOf(p).Equal(want):
		return fail(KindNameTaken, "a different rule named %q already exists; it is never overwritten", r.Name)
	case !wrote[p.Priority]:
		return fail(KindNameTaken,
			"the rule %q already exists (provisioning state %s) and this resource did not create it, so it is "+
				"neither adopted nor changed. To manage it with this resource, import it by its ID. If another "+
				"resource in this configuration deletes it in the same apply, apply again",
			r.Name, p.ProvisioningState)
	case strings.EqualFold(p.ProvisioningState, "Succeeded"):
		return Action{Kind: ActAdopt, Priority: p.Priority}
	case strings.EqualFold(p.ProvisioningState, "Failed") && r.Etag == "":
		return Action{Kind: ActFail, Err: &ClaimError{Kind: KindOther, Err: errors.New(
			"the rule " + fmt.Sprintf("%q", r.Name) + " is in the Failed state and Azure reported no etag for it, so it is not deleted; " +
				"delete it and apply again")}}
	case strings.EqualFold(p.ProvisioningState, "Failed"):
		return Action{Kind: ActDeleteFailed, Etag: r.Etag}
	default:
		return Action{Kind: ActWait, State: p.ProvisioningState}
	}
}
