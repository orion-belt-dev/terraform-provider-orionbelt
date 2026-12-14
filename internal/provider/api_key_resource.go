package provider

import (
	"context"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ resource.ResourceWithConfigure   = (*apiKeyResource)(nil)
	_ resource.ResourceWithImportState = (*apiKeyResource)(nil)
)

// apiKeyResource manages a long-lived API key. The key secret is returned
// by the gateway only at creation time and is never stored in Terraform
// state. Use the orionbelt_api_key ephemeral resource when you need the
// secret value in your configuration.
type apiKeyResource struct {
	data *providerData
}

type apiKeyModel struct {
	ID           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	LifetimeDays types.Int64  `tfsdk:"lifetime_days"`
	KeyPrefix    types.String `tfsdk:"key_prefix"`
	ExpiresAt    types.String `tfsdk:"expires_at"`
}

func newAPIKeyResource() resource.Resource {
	return &apiKeyResource{}
}

func (r *apiKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_key"
}

func (r *apiKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A long-lived API key for the gateway. " +
			"The key secret is returned only at creation time and is never stored in Terraform state; " +
			"use the orionbelt_api_key ephemeral resource when you need the secret in your configuration.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Key ID.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Description:   "Human-readable label for the key. Changing it replaces the key.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.LengthBetween(1, 128)},
			},
			"lifetime_days": schema.Int64Attribute{
				Description:   "How long the key is valid, in days. Null means the key never expires. Changing it replaces the key.",
				Optional:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
				Validators:    []validator.Int64{int64validator.AtLeast(1)},
			},
			"key_prefix": schema.StringAttribute{
				Description:   "First characters of the key, for identification without the secret.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"expires_at": schema.StringAttribute{
				Description:   "RFC 3339 timestamp when the key expires. Null for keys that never expire.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *apiKeyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *apiKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var plan apiKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq := sdk.CreateAPIKeyRequest{Name: plan.Name.ValueString()}
	if !plan.LifetimeDays.IsNull() && !plan.LifetimeDays.IsUnknown() {
		days := int(plan.LifetimeDays.ValueInt64())
		createReq.ExpiresIn = &days
	}

	out, err := r.data.client.CreateAPIKey(ctx, createReq)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot create API key", err)
		return
	}

	state := apiKeyModel{
		ID:        types.StringValue(out.ID),
		Name:      types.StringValue(out.Name),
		KeyPrefix: types.StringValue(out.KeyPrefix),
		ExpiresAt: types.StringNull(),
	}
	if out.ExpiresAt != nil {
		state.ExpiresAt = types.StringValue(out.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if !plan.LifetimeDays.IsNull() {
		state.LifetimeDays = plan.LifetimeDays
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *apiKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state apiKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	keys, err := readRetryValue(ctx, func(ctx context.Context) ([]sdk.APIKey, error) {
		return r.data.client.ListAPIKeys(ctx)
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list API keys", err)
		return
	}

	for i := range keys {
		if keys[i].ID != state.ID.ValueString() {
			continue
		}
		k := &keys[i]
		state.Name = types.StringValue(k.Name)
		state.KeyPrefix = types.StringValue(k.KeyPrefix)
		state.ExpiresAt = types.StringNull()
		if k.ExpiresAt != nil {
			state.ExpiresAt = types.StringValue(k.ExpiresAt.UTC().Format(time.RFC3339))
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
		return
	}
	// Key not found — it was revoked or deleted outside Terraform.
	resp.State.RemoveResource(ctx)
}

// Update is not implemented because every mutable field has RequiresReplace.
func (r *apiKeyResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Update not supported", "orionbelt_api_key does not support in-place update; changing any field replaces the key.")
}

func (r *apiKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state apiKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Revoke first so the key stops working immediately, then delete the record.
	if err := r.data.client.RevokeAPIKey(ctx, state.ID.ValueString()); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot revoke API key", err)
		return
	}
	if err := r.data.client.DeleteAPIKey(ctx, state.ID.ValueString()); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete API key", err)
	}
}

func (r *apiKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
