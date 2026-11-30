package nsgrule

import (
	"slices"
	"strings"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

// Body is the part of a security rule that decides whether two rules are the same rule:
// everything but the name, priority, provisioning state, etag and ID.
type Body struct {
	Protocol, Direction, Access, Description string

	SourcePorts, DestinationPorts       []string
	SourcePrefixes, DestinationPrefixes []string
	SourceASGs, DestinationASGs         []string
}

// BodyOf returns the body of a rule's properties. A singular field counts as a set with
// one entry.
func BodyOf(p network.RuleProperties) Body {
	return Body{
		Protocol: p.Protocol, Direction: p.Direction, Access: p.Access, Description: p.Description,
		SourcePorts:         withSingle(p.SourcePortRanges, p.SourcePortRange),
		DestinationPorts:    withSingle(p.DestinationPortRanges, p.DestinationPortRange),
		SourcePrefixes:      withSingle(p.SourceAddressPrefixes, p.SourceAddressPrefix),
		DestinationPrefixes: withSingle(p.DestinationAddressPrefixes, p.DestinationAddressPrefix),
		SourceASGs:          ids(p.SourceApplicationSecurityGroups),
		DestinationASGs:     ids(p.DestinationApplicationSecurityGroups),
	}
}

func withSingle(set []string, single string) []string {
	out := slices.Clone(set)
	if single != "" {
		out = append(out, single)
	}
	return out
}

func ids(refs []network.SubResource) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.ID)
	}
	return out
}

// Normalize returns the body in the form two bodies are compared in: protocol,
// direction and access in lower case, every set sorted without duplicates, and prefixes
// and application security group IDs in lower case. The description is kept exactly.
func (b Body) Normalize() Body {
	return Body{
		Protocol: strings.ToLower(b.Protocol), Direction: strings.ToLower(b.Direction),
		Access: strings.ToLower(b.Access), Description: b.Description,
		SourcePorts:         sortedSet(b.SourcePorts, false),
		DestinationPorts:    sortedSet(b.DestinationPorts, false),
		SourcePrefixes:      sortedSet(b.SourcePrefixes, true),
		DestinationPrefixes: sortedSet(b.DestinationPrefixes, true),
		SourceASGs:          sortedSet(b.SourceASGs, true),
		DestinationASGs:     sortedSet(b.DestinationASGs, true),
	}
}

func sortedSet(in []string, fold bool) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if fold {
			s = strings.ToLower(s)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Equal reports whether two bodies describe the same rule.
func (b Body) Equal(o Body) bool {
	x, y := b.Normalize(), o.Normalize()
	return x.Protocol == y.Protocol && x.Direction == y.Direction && x.Access == y.Access &&
		x.Description == y.Description &&
		slices.Equal(x.SourcePorts, y.SourcePorts) && slices.Equal(x.DestinationPorts, y.DestinationPorts) &&
		slices.Equal(x.SourcePrefixes, y.SourcePrefixes) && slices.Equal(x.DestinationPrefixes, y.DestinationPrefixes) &&
		slices.Equal(x.SourceASGs, y.SourceASGs) && slices.Equal(x.DestinationASGs, y.DestinationASGs)
}
