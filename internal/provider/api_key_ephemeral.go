package provider

import (
	"context"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	ephemeralschema "github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ ephemeral.EphemeralResource              = (*apiKeyEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithConfigure = (*apiKeyEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithClose     = (*apiKeyEphemeral)(nil)
)

// apiKeyEphemeral creates a temporary API key when opened and revokes it when
// closed. The plain-text secret is available as the `secret` result attribute
// and is never stored in state.
//
// Requires Terraform 1.10 or later. Not supported in OpenTofu.
type apiKeyEphemeral struct {
	data *providerData
}

type apiKeyEphemeralModel struct {
	Name         types.String `tfsdk:"name"`
	LifetimeDays types.Int64  `tfsdk:"lifetime_days"`
	Secret       types.String `tfsdk:"secret"`
	KeyPrefix    types.String `tfsdk:"key_prefix"`
	ExpiresAt    types.String `tfsdk:"expires_at"`
}

func newAPIKeyEphemeral() ephemeral.EphemeralResource {
	return &apiKeyEphemeral{}
}

func (r *apiKeyEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_key"
}

func (r *apiKeyEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = ephemeralschema.Schema{
		Description: "Creates a temporary API key and exposes the secret. " +
			"The key is revoked when the ephemeral resource is closed by Terraform. " +
			"Requires Terraform 1.10+. Not supported in OpenTofu.",
		Attributes: map[string]ephemeralschema.Attribute{
			"name": ephemeralschema.StringAttribute{
				Description: "Human-readable label for the key.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthBetween(1, 128)},
			},
			"lifetime_days": ephemeralschema.Int64Attribute{
				Description: "How long the key is valid, in days. Null means the key never expires.",
				Optional:    true,
				Validators:  []validator.Int64{int64validator.AtLeast(1)},
			},
			"secret": ephemeralschema.StringAttribute{
				Description: "The raw API key value. Use this in provider configurations or other secrets that need the key.",
				Computed:    true,
				Sensitive:   true,
			},
			"key_prefix": ephemeralschema.StringAttribute{
				Description: "First characters of the key, for identification without the secret.",
				Computed:    true,
			},
			"expires_at": ephemeralschema.StringAttribute{
				Description: "RFC 3339 timestamp when the key expires, or null if it never expires.",
				Computed:    true,
			},
		},
	}
}

func (r *apiKeyEphemeral) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// privateKeyIDKey is the private state key under which the new key's ID is stored.
const privateKeyIDKey = "key_id"

func (r *apiKeyEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var cfg apiKeyEphemeralModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq := sdk.CreateAPIKeyRequest{Name: cfg.Name.ValueString()}
	if !cfg.LifetimeDays.IsNull() && !cfg.LifetimeDays.IsUnknown() {
		days := int(cfg.LifetimeDays.ValueInt64())
		createReq.ExpiresIn = &days
	}

	out, err := r.data.client.CreateAPIKey(ctx, createReq)
	if err != nil {
		resp.Diagnostics.AddError("Cannot create API key", err.Error())
		return
	}

	// Store the key ID so Close can revoke it.
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, privateKeyIDKey, []byte(out.ID))...)
	if resp.Diagnostics.HasError() {
		return
	}

	result := apiKeyEphemeralModel{
		Name:      types.StringValue(out.Name),
		Secret:    types.StringValue(out.APIKey),
		KeyPrefix: types.StringValue(out.KeyPrefix),
		ExpiresAt: types.StringNull(),
	}
	if cfg.LifetimeDays.IsNull() {
		result.LifetimeDays = types.Int64Null()
	} else {
		result.LifetimeDays = cfg.LifetimeDays
	}
	if out.ExpiresAt != nil {
		result.ExpiresAt = types.StringValue(out.ExpiresAt.UTC().Format(time.RFC3339))
	}
	resp.Diagnostics.Append(resp.Result.Set(ctx, result)...)
}

func (r *apiKeyEphemeral) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	if r.data == nil || r.data.client == nil {
		// Provider was not configured; nothing to revoke.
		return
	}

	idBytes, diags := req.Private.GetKey(ctx, privateKeyIDKey)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || len(idBytes) == 0 {
		return
	}

	keyID := string(idBytes)
	if err := r.data.client.RevokeAPIKey(ctx, keyID); err != nil && !isNotFound(err) {
		resp.Diagnostics.AddError("Cannot revoke ephemeral API key", err.Error())
	}
}
