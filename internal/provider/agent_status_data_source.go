package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSourceWithConfigure = (*agentStatusDataSource)(nil)

// agentStatusDataSource checks whether a machine's agent is currently
// connected to the gateway.
type agentStatusDataSource struct {
	data *providerData
}

type agentStatusModel struct {
	MachineID types.String `tfsdk:"machine_id"`
	Connected types.Bool   `tfsdk:"connected"`
}

func newAgentStatusDataSource() datasource.DataSource {
	return &agentStatusDataSource{}
}

func (d *agentStatusDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_status"
}

func (d *agentStatusDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Live connectivity status of an agent. Use it in check blocks to assert that a machine is reachable.",
		Attributes: map[string]schema.Attribute{
			"machine_id": schema.StringAttribute{
				Required:    true,
				Description: "Machine ID whose agent to check.",
			},
			"connected": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the agent is connected to the gateway right now.",
			},
		},
	}
}

func (d *agentStatusDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *agentStatusDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireClient(d.data, &resp.Diagnostics) {
		return
	}
	var cfg agentStatusModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	agents, err := d.data.client.ListConnectedAgents(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot list connected agents", err.Error())
		return
	}

	connected := false
	for _, id := range agents {
		if id == cfg.MachineID.ValueString() {
			connected = true
			break
		}
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, agentStatusModel{
		MachineID: cfg.MachineID,
		Connected: types.BoolValue(connected),
	})...)
}
