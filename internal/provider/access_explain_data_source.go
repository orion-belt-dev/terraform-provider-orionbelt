package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSourceWithConfigure = (*accessExplainDataSource)(nil)

// accessExplainDataSource answers "can user X reach machine Y as remote_user Z
// with access_type T?" and shows the chain of grants, roles and requests that
// produced the decision.
type accessExplainDataSource struct {
	data *providerData
}

type accessExplainModel struct {
	Machine    types.String      `tfsdk:"machine"`
	User       types.String      `tfsdk:"user"`
	AccessType types.String      `tfsdk:"access_type"`
	RemoteUser types.String      `tfsdk:"remote_user"`
	Allowed    types.Bool        `tfsdk:"allowed"`
	Summary    types.String      `tfsdk:"summary"`
	UserID     types.String      `tfsdk:"user_id"`
	Username   types.String      `tfsdk:"username"`
	MachineID  types.String      `tfsdk:"machine_id"`
	Chain      []accessLinkModel `tfsdk:"chain"`
}

// accessLinkModel maps one sdk.AccessLink to Terraform state.
type accessLinkModel struct {
	Relation  types.String `tfsdk:"relation"`
	Ref       types.String `tfsdk:"ref"`
	Holds     types.Bool   `tfsdk:"holds"`
	Detail    types.String `tfsdk:"detail"`
	Via       types.String `tfsdk:"via"`
	Reason    types.String `tfsdk:"reason"`
	GrantedBy types.String `tfsdk:"granted_by"`
	At        types.String `tfsdk:"at"`
	ExpiresAt types.String `tfsdk:"expires_at"`
}

func newAccessExplainDataSource() datasource.DataSource {
	return &accessExplainDataSource{}
}

func (d *accessExplainDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_explain"
}

func (d *accessExplainDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	link := map[string]schema.Attribute{
		"relation":   schema.StringAttribute{Computed: true},
		"ref":        schema.StringAttribute{Computed: true, Description: `permission:<id>, access_request:<id>, or role:<role>.`},
		"holds":      schema.BoolAttribute{Computed: true, Description: "True when this link authorises the access."},
		"detail":     schema.StringAttribute{Computed: true},
		"via":        schema.StringAttribute{Computed: true},
		"reason":     schema.StringAttribute{Computed: true},
		"granted_by": schema.StringAttribute{Computed: true},
		"at":         schema.StringAttribute{Computed: true},
		"expires_at": schema.StringAttribute{Computed: true},
	}
	resp.Schema = schema.Schema{
		Description: "Explain whether a user can reach a machine and why, " +
			"based on the gateway's live access graph. Use it in check blocks to assert reachability.",
		Attributes: map[string]schema.Attribute{
			"machine": schema.StringAttribute{
				Required:    true,
				Description: "Machine name or ID.",
			},
			"user": schema.StringAttribute{
				Required:    true,
				Description: "User name or ID.",
			},
			"access_type": schema.StringAttribute{
				Required:    true,
				Description: "ssh, scp, rdp, vnc, or k8s.",
			},
			"remote_user": schema.StringAttribute{
				Optional:    true,
				Description: "Remote account on the machine, e.g. deploy.",
			},
			"allowed":    schema.BoolAttribute{Computed: true, Description: "True when the user can reach the machine."},
			"summary":    schema.StringAttribute{Computed: true},
			"user_id":    schema.StringAttribute{Computed: true},
			"username":   schema.StringAttribute{Computed: true},
			"machine_id": schema.StringAttribute{Computed: true},
			"chain": schema.ListNestedAttribute{
				Computed:     true,
				Description:  "Relationships the gateway evaluated to reach its decision.",
				NestedObject: schema.NestedAttributeObject{Attributes: link},
			},
		},
	}
}

func (d *accessExplainDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *accessExplainDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireClient(d.data, &resp.Diagnostics) {
		return
	}
	var cfg accessExplainModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	remoteUser := ""
	if !cfg.RemoteUser.IsNull() && !cfg.RemoteUser.IsUnknown() {
		remoteUser = cfg.RemoteUser.ValueString()
	}
	explanation, err := d.data.client.ExplainAccess(ctx,
		cfg.Machine.ValueString(),
		remoteUser,
		cfg.AccessType.ValueString(),
		cfg.User.ValueString(),
	)
	if err != nil {
		resp.Diagnostics.AddError("Cannot explain access", err.Error())
		return
	}

	out := accessExplainModel{
		Machine:    cfg.Machine,
		User:       cfg.User,
		AccessType: cfg.AccessType,
		RemoteUser: cfg.RemoteUser,
		Allowed:    types.BoolValue(explanation.Allowed),
		Summary:    types.StringValue(explanation.Summary),
		UserID:     types.StringValue(explanation.UserID),
		Username:   types.StringValue(explanation.Username),
		MachineID:  types.StringValue(explanation.MachineID),
		Chain:      []accessLinkModel{},
	}
	for _, l := range explanation.Chain {
		link := accessLinkModel{
			Relation:  types.StringValue(l.Relation),
			Ref:       types.StringValue(l.Ref),
			Holds:     types.BoolValue(l.Holds),
			Detail:    types.StringValue(l.Detail),
			Via:       types.StringValue(l.Via),
			Reason:    types.StringValue(l.Reason),
			GrantedBy: types.StringValue(l.GrantedBy),
			At:        formatExpiry(l.At),
			ExpiresAt: formatExpiry(l.ExpiresAt),
		}
		out.Chain = append(out.Chain, link)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, out)...)
}
