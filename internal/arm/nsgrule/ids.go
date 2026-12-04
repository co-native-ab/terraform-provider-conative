package nsgrule

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// NSGID is a parsed network security group ID. Raw is the ID exactly as given; the
// other fields are its segments, byte for byte.
type NSGID struct {
	Raw, Subscription, ResourceGroup, Name string
}

// RuleID is a parsed security rule ID. Raw is the ID exactly as given and NSGID is the
// byte prefix of Raw that names the group.
type RuleID struct {
	Raw, NSGID, Subscription, ResourceGroup, NSGName, Name string
}

const nsgIDShape = "/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Network/networkSecurityGroups/{name}"

// nsgKeywords are the fixed segments of a group ID by position; Azure compares them
// ignoring case.
var nsgKeywords = map[int]string{0: "subscriptions", 2: "resourceGroups", 4: "providers", 5: "Microsoft.Network", 6: "networkSecurityGroups"}

// splitNSG checks the first eight segments of an ID against the group ID shape.
func splitNSG(segs []string) bool {
	if len(segs) < 8 {
		return false
	}
	for i, kw := range nsgKeywords {
		if !strings.EqualFold(segs[i], kw) {
			return false
		}
	}
	return segs[1] != "" && segs[3] != "" && segs[7] != ""
}

// ParseNSGID parses a network security group ID.
func ParseNSGID(raw string) (NSGID, error) {
	segs, ok := segments(raw)
	if !ok || len(segs) != 8 || !splitNSG(segs) {
		return NSGID{}, fmt.Errorf("%q is not a network security group ID of the form %s", raw, nsgIDShape)
	}
	return NSGID{Raw: raw, Subscription: segs[1], ResourceGroup: segs[3], Name: segs[7]}, nil
}

// ParseRuleID parses a security rule ID. The group ID is cut from the raw string, never
// rebuilt, so the letter case and bytes of every segment are kept.
func ParseRuleID(raw string) (RuleID, error) {
	bad := fmt.Errorf("%q is not a security rule ID of the form %s/securityRules/{name}", raw, nsgIDShape)
	segs, ok := segments(raw)
	if !ok || len(segs) != 10 || !splitNSG(segs) || !strings.EqualFold(segs[8], "securityRules") || segs[9] == "" {
		return RuleID{}, bad
	}
	name := segs[9]
	suffix := "/securityRules/" + name
	if len(raw) <= len(suffix) || !strings.EqualFold(raw[len(raw)-len(suffix):], suffix) {
		return RuleID{}, bad
	}
	return RuleID{
		Raw: raw, NSGID: raw[:len(raw)-len(suffix)],
		Subscription: segs[1], ResourceGroup: segs[3], NSGName: segs[7], Name: name,
	}, nil
}

// segments splits an ID that starts with a slash into its segments. A segment of dots
// only is refused: in a URL path it would name another resource.
func segments(raw string) ([]string, bool) {
	if !strings.HasPrefix(raw, "/") {
		return nil, false
	}
	segs := strings.Split(raw[1:], "/")
	for _, s := range segs {
		if s == "." || s == ".." {
			return nil, false
		}
	}
	return segs, true
}

// ruleName is the form Azure accepts for the name of a security rule.
var ruleName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,78}[A-Za-z0-9_])?$`)

// CheckRuleName reports why a name is not one Azure accepts for a security rule.
func CheckRuleName(name string) error {
	if !ruleName.MatchString(name) {
		return errors.New("must be 1 to 80 characters: letters, digits, underscores, periods and hyphens, " +
			"starting with a letter or digit and ending with a letter, digit or underscore")
	}
	return nil
}

// RuleIDFor builds the ID of the rule name in the group nsgID, keeping nsgID as given.
func RuleIDFor(nsgID, name string) string { return nsgID + "/securityRules/" + name }
