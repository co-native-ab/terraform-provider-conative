package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/co-native-ab/terraform-provider-conative/internal/acctest/azurenetworkfake"
)

const armTestSubscription = "00000000-0000-0000-0000-000000000000"

// newARMTestProvider builds a provider whose Resource Manager endpoint is the network
// fake and whose pauses do not wait. Only test files can do this: the field is
// unexported.
func newARMTestProvider() *conativeProvider {
	return &conativeProvider{version: "test", acmeEnv: productionACMEEnv(), armEnv: armEnv{
		resourceManagerURL: acc.AzureNetwork.URL,
		httpClient:         acc.HTTPClient(),
		sleep:              func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
		jitter:             func(time.Duration) time.Duration { return 0 },
	}}
}

func armProviderFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"conative": func() (tfprotov6.ProviderServer, error) {
			return providerserver.NewProtocol6WithError(newARMTestProvider())()
		},
	}
}

// armProviderConfig is the provider block of the arm acceptance configurations. The
// token comes from an ephemeral, sensitive variable, as it would in practice.
func armProviderConfig() string {
	return `
variable "arm_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

provider "conative" {
  arm = {
    access_token = var.arm_token
  }
}
`
}

func armVariables() config.Variables {
	return config.Variables{"arm_token": config.StringVariable(acc.ResourceManagerToken)}
}

var armCounter atomic.Int64

// newNSG registers an empty group in the fake under a resource group unique to the test
// and returns its ID.
func newNSG(t *testing.T) string {
	t.Helper()
	return newNSGIn(t, fmt.Sprintf("network-%d", armCounter.Add(1)))
}

func newNSGIn(t *testing.T, resourceGroup string) string {
	t.Helper()
	id := acc.AzureNetwork.AddNSG(armTestSubscription, resourceGroup, "shared")
	t.Cleanup(func() { acc.AzureNetwork.RemoveNSG(id) })
	return id
}

// armRule is the configuration of one rule resource.
type armRule struct {
	Type     string // "inbound" or "outbound"; default inbound
	Address  string // resource name; default "r"
	NSG      string
	Name     string // default "web"
	Body     string // the match fields; default armBody
	Timeouts string
}

const armBody = `
  protocol                 = "Tcp"
  description              = "web traffic"
  source_port_range        = "*"
  destination_port_ranges  = ["443", "80"]
  source_address_prefixes  = ["10.0.0.0/8", "192.168.0.0/16"]
  destination_address_prefix = "VirtualNetwork"
`

func (r armRule) hcl() string {
	if r.Type == "" {
		r.Type = "inbound"
	}
	if r.Address == "" {
		r.Address = "r"
	}
	if r.Name == "" {
		r.Name = "web"
	}
	if r.Body == "" {
		r.Body = armBody
	}
	return fmt.Sprintf(`
resource "conative_arm_nsg_%s_allow_rule" %q {
  network_security_group_id = %q
  name                      = %q
%s
%s
}
`, r.Type, r.Address, r.NSG, r.Name, r.Body, r.Timeouts)
}

func (r armRule) address() string {
	t, a := r.Type, r.Address
	if t == "" {
		t = "inbound"
	}
	if a == "" {
		a = "r"
	}
	return "conative_arm_nsg_" + t + "_allow_rule." + a
}

func armConfigOf(rules ...armRule) string {
	var b strings.Builder
	b.WriteString(armProviderConfig())
	for _, r := range rules {
		b.WriteString(r.hcl())
	}
	return b.String()
}

// seedRule is an Allow rule of the default body, for seeding the fake.
func seedRule(name, dir string, priority int64) azurenetworkfake.Rule {
	return azurenetworkfake.Rule{
		Name: name, Direction: dir, Access: "Allow", Priority: priority,
		Properties: map[string]any{
			"protocol": "Tcp", "description": "web traffic", "sourcePortRange": "*",
			"destinationPortRanges":    []any{"443", "80"},
			"sourceAddressPrefixes":    []any{"10.0.0.0/8", "192.168.0.0/16"},
			"destinationAddressPrefix": "VirtualNetwork",
		},
	}
}

func denyRule(name, dir string, priority int64) azurenetworkfake.Rule {
	r := seedRule(name, dir, priority)
	r.Access = "Deny"
	return r
}

// armMark is a position in the network fake's journal.
func armMark() int { return acc.AzureNetwork.Journal.Mark() }

// armNoWritesSince fails when the fake saw a PUT or DELETE since the mark.
func armNoWritesSince(mark *int) func(*terraform.State) error {
	return func(*terraform.State) error {
		if w := acc.AzureNetwork.Journal.WritesSince(*mark); len(w) > 0 {
			return fmt.Errorf("unexpected writes: %v", w)
		}
		return nil
	}
}

// armRequestsSince lists the requests the fake saw since the mark as "METHOD path".
func armRequestsSince(mark int) []string {
	var out []string
	for _, e := range acc.AzureNetwork.Journal.Since(mark) {
		out = append(out, e.String())
	}
	return out
}

// armPuts returns the PUTs since the mark.
func armPuts(mark int) int {
	n := 0
	for _, e := range acc.AzureNetwork.Journal.WritesSince(mark) {
		if e.Method == http.MethodPut {
			n++
		}
	}
	return n
}

// errorText matches an error summary or detail across the line breaks Terraform adds.
func errorText(s string) *regexp.Regexp {
	words := strings.Fields(regexp.QuoteMeta(s))
	return regexp.MustCompile(`(?s)` + strings.Join(words, `\s+`))
}

// azureRule is a rule as the network fake holds it.
type azureRule = azurenetworkfake.Rule
