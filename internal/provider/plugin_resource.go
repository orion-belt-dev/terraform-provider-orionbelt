package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ resource.ResourceWithConfigure   = (*pluginResource)(nil)
	_ resource.ResourceWithImportState = (*pluginResource)(nil)
)

// pluginResource manages an Orion Belt plugin: its enabled state and
// non-secret configuration values. Secret values are accepted via
// config_wo (WriteOnly) and are never stored in state.
type pluginResource struct {
	data *providerData
}

type pluginModel struct {
	ID       types.String            `tfsdk:"id"`
	Name     types.String            `tfsdk:"name"`
	Enabled  types.Bool              `tfsdk:"enabled"`
	Config   map[string]types.String `tfsdk:"config"`
	ConfigWO map[string]types.String `tfsdk:"config_wo"`
}

func newPluginResource() resource.Resource {
	return &pluginResource{}
}

func (r *pluginResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_plugin"
}

func (r *pluginResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an Orion Belt plugin: enables or disables it and sets its configuration. " +
			"Non-secret values are readable via config; secret values should be provided via config_wo and are never stored in state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "Plugin name, used as a stable identifier.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Description:   "Plugin name. Changing it replaces the resource.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"enabled": schema.BoolAttribute{
				Description: "Whether the plugin is enabled. Defaults to true.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"config": schema.MapAttribute{
				Description: "Non-secret plugin configuration key/value pairs. These values are stored in state " +
					"and reflect what the gateway returns. Keys that the plugin schema marks as secret are omitted.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"config_wo": schema.MapAttribute{
				Description: "Secret plugin configuration values. These are sent to the gateway on create and update " +
					"but are never stored in state or returned by reads. Merged with config when calling the API.",
				ElementType: types.StringType,
				Optional:    true,
				WriteOnly:   true,
			},
		},
	}
}

func (r *pluginResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *pluginResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var plan pluginModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyConfig(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *pluginResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var plan pluginModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyConfig(ctx, plan, &resp.State, &resp.Diagnostics)
}

// applyConfig calls UpdatePluginConfig merging config + config_wo and saves state.
func (r *pluginResource) applyConfig(ctx context.Context, plan pluginModel, state *tfsdk.State, diags *diag.Diagnostics) {
	// Merge non-secret config and write-only secret config into one map.
	merged := map[string]interface{}{}
	for k, v := range plan.Config {
		if !v.IsNull() && !v.IsUnknown() {
			merged[k] = v.ValueString()
		}
	}
	for k, v := range plan.ConfigWO {
		if !v.IsNull() && !v.IsUnknown() {
			merged[k] = v.ValueString()
		}
	}

	info, cfgErr, err := r.data.client.UpdatePluginConfig(ctx, plan.Name.ValueString(), plan.Enabled.ValueBool(), merged)
	if err != nil {
		addAPIError(diags, "Cannot configure plugin", err)
		return
	}
	if cfgErr != "" {
		diags.AddWarning("Plugin configuration error", cfgErr)
	}

	diags.Append(state.Set(ctx, pluginModelFromInfo(plan, info))...)
}

func (r *pluginResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state pluginModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	plugins, err := readRetryValue(ctx, func(ctx context.Context) ([]sdk.PluginInfo, error) {
		return r.data.client.ListPlugins(ctx)
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list plugins", err)
		return
	}

	name := state.Name.ValueString()
	for i := range plugins {
		if plugins[i].Name == name {
			resp.Diagnostics.Append(resp.State.Set(ctx, pluginModelFromInfo(state, &plugins[i]))...)
			return
		}
	}
	// Plugin not found — remove from state so Terraform plans a re-create.
	resp.State.RemoveResource(ctx)
}

func (r *pluginResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state pluginModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := r.data.client.DisablePlugin(ctx, state.Name.ValueString()); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot disable plugin", err)
	}
}

func (r *pluginResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	name := req.ID
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), name)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), name)...)
}

// pluginModelFromInfo builds a pluginModel from an API response. The write-only
// config_wo is never stored in state. Keys that the plugin schema marks as
// Secret are omitted from config (they were provided via config_wo).
func pluginModelFromInfo(prior pluginModel, p *sdk.PluginInfo) pluginModel {
	m := pluginModel{
		ID:       types.StringValue(p.Name),
		Name:     types.StringValue(p.Name),
		Enabled:  types.BoolValue(p.Enabled),
		ConfigWO: nil, // WriteOnly: never stored in state
	}

	// Build the set of keys the plugin marks as secret.
	secretKeys := map[string]bool{}
	for _, f := range p.Schema {
		if f.Secret {
			secretKeys[f.Key] = true
		}
	}

	if len(p.Config) > 0 || len(prior.Config) > 0 {
		cfg := map[string]types.String{}
		for k, v := range p.Config {
			if secretKeys[k] {
				continue
			}
			switch val := v.(type) {
			case string:
				cfg[k] = types.StringValue(val)
			case bool:
				if val {
					cfg[k] = types.StringValue("true")
				} else {
					cfg[k] = types.StringValue("false")
				}
				// Other JSON types (numbers, objects) are skipped; use config_wo for those.
			}
		}
		if len(cfg) > 0 {
			m.Config = cfg
		}
	}
	return m
}
