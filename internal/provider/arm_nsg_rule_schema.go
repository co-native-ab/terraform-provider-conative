package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
	"github.com/co-native-ab/terraform-provider-conative/internal/arm/nsgrule"
)

func validateNSGID(s string) error {
	_, err := nsgrule.ParseNSGID(s)
	return err
}

// armNSGRuleProtocols are the protocols a security rule accepts, as Azure spells them.
var armNSGRuleProtocols = []string{"Tcp", "Udp", "Icmp", "Esp", "Ah", "*"}

func (r *armNSGRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	dir := r.direction.Lower()
	identity := []planmodifier.String{identityModifier{}}
	ports := func(side string) (schema.StringAttribute, schema.SetAttribute) {
		return schema.StringAttribute{
			MarkdownDescription: fmt.Sprintf("A %s port or port range, such as `443`, `1024-65535` or `*`. "+
				"Exactly one of `%s_port_range` and `%s_port_ranges` must be set.", side, side, side),
			Optional: true,
		}, schema.SetAttribute{
			MarkdownDescription: fmt.Sprintf("%s ports or port ranges. Exactly one of `%s_port_range` and "+
				"`%s_port_ranges` must be set.", capitalize(side), side, side),
			ElementType: types.StringType,
			Optional:    true,
			Validators:  []validator.Set{setSize{min: 1}},
		}
	}
	addresses := func(side string) (schema.StringAttribute, schema.SetAttribute, schema.SetAttribute) {
		one := fmt.Sprintf("Exactly one of `%[1]s_address_prefix`, `%[1]s_address_prefixes` and "+
			"`%[1]s_application_security_group_ids` must be set.", side)
		return schema.StringAttribute{
			MarkdownDescription: fmt.Sprintf("A %s address prefix: a CIDR range, an IP address, `*` or a service tag "+
				"such as `VirtualNetwork`. %s", side, one),
			Optional: true,
		}, schema.SetAttribute{
			MarkdownDescription: fmt.Sprintf("%s address prefixes. %s Compared without regard to letter case.", capitalize(side), one),
			ElementType:         types.StringType,
			Optional:            true,
			Validators:          []validator.Set{setSize{min: 1}},
		}, schema.SetAttribute{
			MarkdownDescription: fmt.Sprintf("IDs of %s application security groups, 1 to 10. %s Compared without "+
				"regard to letter case.", side, one),
			ElementType: types.StringType,
			Optional:    true,
			Validators:  []validator.Set{setSize{min: 1, max: 10}},
		}
	}
	srcPort, srcPorts := ports("source")
	dstPort, dstPorts := ports("destination")
	srcPrefix, srcPrefixes, srcASGs := addresses("source")
	dstPrefix, dstPrefixes, dstASGs := addresses("destination")

	resp.Schema = schema.Schema{
		MarkdownDescription: fmt.Sprintf("An %[1]s Allow security rule in an Azure network security group that picks its own "+
			"priority. On create, the provider reads the group, takes the lowest %[1]s priority from %[2]d to %[3]d that "+
			"no %[1]s rule uses, and writes the rule only if no rule of that name exists. When another writer takes the "+
			"same priority first, it reads the group again and takes the next free one, so several configurations can "+
			"add rules to one shared group at the same time. "+
			"The create-only write relies on Azure behaviour that Microsoft does not document (the `If-None-Match: *` "+
			"condition on a security rule), measured on API version `%[4]s`. "+
			"Only %[1]s Allow rules are supported, and the create fails while an %[1]s Deny rule has a priority from "+
			"%[2]d to %[3]d. A rule of the same name that already exists is never adopted or changed, even when it "+
			"is identical: the create fails, and the rule can be imported.",
			dir, nsgrule.MinPriority, nsgrule.MaxPriority, network.APIVersion),
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The rule's Azure Resource Manager ID.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"network_security_group_id": schema.StringAttribute{
				MarkdownDescription: "The ID of the network security group. Changing it replaces the rule; a change in " +
					"letter case only is not a change.",
				Required:      true,
				Validators:    []validator.String{checkString("must be a network security group ID", validateNSGID)},
				PlanModifiers: identity,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The rule's name: 1 to 80 letters, digits, underscores, periods and hyphens, starting " +
					"with a letter or digit and ending with a letter, digit or underscore. Changing it replaces the rule; a change in " +
					"letter case only is not a change.",
				Required:      true,
				Validators:    []validator.String{checkString("must be a name Azure accepts for a security rule", nsgrule.CheckRuleName)},
				PlanModifiers: identity,
			},
			"priority": schema.Int64Attribute{
				MarkdownDescription: fmt.Sprintf("The priority the rule claimed, from %d to %d. It stays the same for the "+
					"life of the rule.", nsgrule.MinPriority, nsgrule.MaxPriority),
				Computed:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"protocol": schema.StringAttribute{
				MarkdownDescription: "The protocol: `Tcp`, `Udp`, `Icmp`, `Esp`, `Ah` or `*`.",
				Required:            true,
				Validators:          []validator.String{checkString("must be Tcp, Udp, Icmp, Esp, Ah or *", oneOf(armNSGRuleProtocols...))},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "A description of the rule, at most 140 characters.",
				Optional:            true,
				Validators:          []validator.String{checkString("must be at most 140 characters", lengthBetween(0, 140))},
			},
			"source_port_range":                          srcPort,
			"source_port_ranges":                         srcPorts,
			"destination_port_range":                     dstPort,
			"destination_port_ranges":                    dstPorts,
			"source_address_prefix":                      srcPrefix,
			"source_address_prefixes":                    srcPrefixes,
			"source_application_security_group_ids":      srcASGs,
			"destination_address_prefix":                 dstPrefix,
			"destination_address_prefixes":               dstPrefixes,
			"destination_application_security_group_ids": dstASGs,
		},
		Blocks: map[string]schema.Block{
			"timeouts": armTimeoutsBlock(),
		},
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

func (r *armNSGRuleResource) ConfigValidators(context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		exactlyOneOf{"source_port_range", "source_port_ranges"},
		exactlyOneOf{"destination_port_range", "destination_port_ranges"},
		exactlyOneOf{"source_address_prefix", "source_address_prefixes", "source_application_security_group_ids"},
		exactlyOneOf{"destination_address_prefix", "destination_address_prefixes", "destination_application_security_group_ids"},
	}
}
