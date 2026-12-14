package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/action"
	actionschema "github.com/hashicorp/terraform-plugin-framework/action/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Terraform actions require Terraform 1.14 or later. They are not supported in OpenTofu.

var (
	_ action.ActionWithConfigure = (*agentDrainAction)(nil)
	_ action.ActionWithConfigure = (*agentUndrainAction)(nil)
	_ action.ActionWithConfigure = (*agentReloadAction)(nil)
	_ action.ActionWithConfigure = (*agentUpdateAction)(nil)
)

// agentActionBase holds provider data for all agent actions.
type agentActionBase struct {
	data *providerData
}

func (a *agentActionBase) Configure(_ context.Context, req action.ConfigureRequest, resp *action.ConfigureResponse) {
	a.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// --- orionbelt_agent_drain ---

type agentDrainAction struct {
	agentActionBase
}

type agentDrainModel struct {
	MachineID types.String `tfsdk:"machine_id"`
	Seconds   types.Int64  `tfsdk:"seconds"`
}

func newAgentDrainAction() action.Action {
	return &agentDrainAction{}
}

func (a *agentDrainAction) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_drain"
}

func (a *agentDrainAction) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = actionschema.Schema{
		Description: "Drain an agent: tell it to finish active sessions and reject new ones. " +
			"Requires Terraform 1.14+. Not supported in OpenTofu.",
		Attributes: map[string]actionschema.Attribute{
			"machine_id": actionschema.StringAttribute{
				Description: "Machine ID of the agent to drain.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"seconds": actionschema.Int64Attribute{
				Description: "Drain timeout in seconds. If omitted the agent uses its default.",
				Optional:    true,
				Validators:  []validator.Int64{int64validator.AtLeast(1)},
			},
		},
	}
}

func (a *agentDrainAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	if !requireClient(a.data, &resp.Diagnostics) {
		return
	}
	var cfg agentDrainModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cmd := "orion:drain"
	if !cfg.Seconds.IsNull() && !cfg.Seconds.IsUnknown() {
		cmd = fmt.Sprintf("orion:drain %d", cfg.Seconds.ValueInt64())
	}

	if _, err := a.data.client.SendAgentCommand(ctx, cfg.MachineID.ValueString(), cmd); err != nil {
		resp.Diagnostics.AddError("Cannot drain agent", err.Error())
	}
}

// --- orionbelt_agent_undrain ---

type agentUndrainAction struct {
	agentActionBase
}

type agentUndrainModel struct {
	MachineID types.String `tfsdk:"machine_id"`
}

func newAgentUndrainAction() action.Action {
	return &agentUndrainAction{}
}

func (a *agentUndrainAction) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_undrain"
}

func (a *agentUndrainAction) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = actionschema.Schema{
		Description: "Undrain an agent: allow it to accept new sessions again. " +
			"Requires Terraform 1.14+. Not supported in OpenTofu.",
		Attributes: map[string]actionschema.Attribute{
			"machine_id": actionschema.StringAttribute{
				Description: "Machine ID of the agent to undrain.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
			},
		},
	}
}

func (a *agentUndrainAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	if !requireClient(a.data, &resp.Diagnostics) {
		return
	}
	var cfg agentUndrainModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := a.data.client.SendAgentCommand(ctx, cfg.MachineID.ValueString(), "orion:undrain"); err != nil {
		resp.Diagnostics.AddError("Cannot undrain agent", err.Error())
	}
}

// --- orionbelt_agent_reload ---

type agentReloadAction struct {
	agentActionBase
}

type agentReloadModel struct {
	MachineID types.String `tfsdk:"machine_id"`
}

func newAgentReloadAction() action.Action {
	return &agentReloadAction{}
}

func (a *agentReloadAction) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_reload"
}

func (a *agentReloadAction) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = actionschema.Schema{
		Description: "Reload an agent's configuration without restarting the process. " +
			"Requires Terraform 1.14+. Not supported in OpenTofu.",
		Attributes: map[string]actionschema.Attribute{
			"machine_id": actionschema.StringAttribute{
				Description: "Machine ID of the agent to reload.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
			},
		},
	}
}

func (a *agentReloadAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	if !requireClient(a.data, &resp.Diagnostics) {
		return
	}
	var cfg agentReloadModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := a.data.client.SendAgentCommand(ctx, cfg.MachineID.ValueString(), "orion:reload"); err != nil {
		resp.Diagnostics.AddError("Cannot reload agent", err.Error())
	}
}

// --- orionbelt_agent_update ---

type agentUpdateAction struct {
	agentActionBase
}

type agentUpdateModel struct {
	MachineID    types.String `tfsdk:"machine_id"`
	URL          types.String `tfsdk:"url"`
	SHA256       types.String `tfsdk:"sha256"`
	DrainSeconds types.Int64  `tfsdk:"drain_seconds"`
}

func newAgentUpdateAction() action.Action {
	return &agentUpdateAction{}
}

func (a *agentUpdateAction) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_update"
}

func (a *agentUpdateAction) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = actionschema.Schema{
		Description: "Update an agent binary in-place. The agent downloads the package from url, " +
			"verifies the SHA-256 hash, drains active sessions, then restarts with the new binary. " +
			"Requires Terraform 1.14+. Not supported in OpenTofu.",
		Attributes: map[string]actionschema.Attribute{
			"machine_id": actionschema.StringAttribute{
				Description: "Machine ID of the agent to update.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"url": actionschema.StringAttribute{
				Description: "URL the agent fetches the new binary or package from.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"sha256": actionschema.StringAttribute{
				Description: "Expected SHA-256 hex digest of the downloaded file.",
				Required:    true,
				Validators:  []validator.String{stringvalidator.LengthBetween(64, 64)},
			},
			"drain_seconds": actionschema.Int64Attribute{
				Description: "Drain timeout in seconds before restarting. If omitted the agent uses its default.",
				Optional:    true,
				Validators:  []validator.Int64{int64validator.AtLeast(1)},
			},
		},
	}
}

func (a *agentUpdateAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	if !requireClient(a.data, &resp.Diagnostics) {
		return
	}
	var cfg agentUpdateModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	parts := []string{
		"orion:update",
		cfg.URL.ValueString(),
		cfg.SHA256.ValueString(),
	}
	if !cfg.DrainSeconds.IsNull() && !cfg.DrainSeconds.IsUnknown() {
		parts = append(parts, fmt.Sprintf("%d", cfg.DrainSeconds.ValueInt64()))
	}
	cmd := strings.Join(parts, " ")

	if _, err := a.data.client.SendAgentCommand(ctx, cfg.MachineID.ValueString(), cmd); err != nil {
		resp.Diagnostics.AddError("Cannot update agent", err.Error())
	}
}
