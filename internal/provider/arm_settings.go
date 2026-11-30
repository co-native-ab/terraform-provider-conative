package provider

import (
	"context"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/co-native-ab/terraform-provider-conative/internal/arm/network"
)

// armEnv holds what the arm resources need besides the token: the Resource Manager
// endpoint, the HTTP client and the clock. New fills the production values. Tests in
// this package set others (a loopback fake, no waiting); nothing outside a test file
// can, and the client refuses a base URL that is not https.
type armEnv struct {
	resourceManagerURL string
	httpClient         *http.Client
	sleep              func(context.Context, time.Duration) error
	jitter             func(time.Duration) time.Duration
}

func productionARMEnv() armEnv {
	return armEnv{resourceManagerURL: resourceManagerBaseURL, sleep: network.Sleep, jitter: fullJitter}
}

// fullJitter returns a random duration from zero up to, but not including, max.
func fullJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(max))) //nolint:gosec // jitter, not a secret
}

// armAccess is the arm area of the provider data: a client, or the reason there is none.
type armAccess struct {
	client *network.Client
	reason string
	sleep  func(context.Context, time.Duration) error
	jitter func(time.Duration) time.Duration
}

type armModel struct {
	AccessToken types.String `tfsdk:"access_token"`
}

func armSettingsSchema() schema.Attribute {
	return schema.SingleNestedAttribute{
		Description: "Settings for the Azure Resource Manager resources (`conative_arm_*`). Required only when one of them " +
			"is used.",
		Optional: true,
		Attributes: map[string]schema.Attribute{
			"access_token": schema.StringAttribute{
				Description: "A Microsoft Entra access token for `https://management.azure.com/.default`. " +
					"The provider never signs in by itself, never stores the token and never writes it to logs. " +
					"Supply it from an ephemeral resource or ephemeral variable.",
				Required:  true,
				Sensitive: true,
			},
		},
	}
}

// configureARM turns the arm settings into access, or records why they are unusable.
func (p *conativeProvider) configureARM(ctx context.Context, obj types.Object, resp *provider.ConfigureResponse) *armAccess {
	env := p.armEnv
	access := &armAccess{sleep: env.sleep, jitter: env.jitter}
	if access.sleep == nil {
		access.sleep = network.Sleep
	}
	if access.jitter == nil {
		access.jitter = fullJitter
	}
	switch {
	case obj.IsNull():
		access.reason = "the arm block is not set"
		return access
	case obj.IsUnknown():
		access.reason = "the arm block is not known until apply"
		return access
	}
	var s armModel
	resp.Diagnostics.Append(obj.As(ctx, &s, basetypes.ObjectAsOptions{})...)
	if resp.Diagnostics.HasError() {
		return access
	}
	switch {
	case s.AccessToken.IsUnknown():
		access.reason = "arm.access_token is not known until apply"
		return access
	case s.AccessToken.IsNull() || s.AccessToken.ValueString() == "":
		access.reason = "arm.access_token is not set"
		return access
	}
	hc := env.httpClient
	if hc == nil {
		hc = defaultHTTPClient()
	}
	c, err := network.New(env.resourceManagerURL, s.AccessToken.ValueString(), hc)
	if err != nil {
		resp.Diagnostics.AddError("Invalid Azure Resource Manager endpoint", err.Error())
		return access
	}
	c.SetSleep(access.sleep)
	access.client = c
	return access
}

// requireARM returns the arm access with a client, or adds an error naming the missing
// setting. It is for create, read, update, delete and import, which only run once
// values are known.
func requireARM(data any, diags *diag.Diagnostics) *armAccess {
	pd, _ := data.(*providerData)
	if pd == nil || pd.arm == nil {
		diags.AddError("Missing Azure Resource Manager access token", "the provider was not configured for this operation")
		return nil
	}
	if pd.arm.client == nil {
		diags.AddError("Missing Azure Resource Manager access token",
			"the provider setting arm.access_token is required for this resource: "+pd.arm.reason)
		return nil
	}
	return pd.arm
}
