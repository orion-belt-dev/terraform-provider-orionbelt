package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"

	"github.com/orion-belt-dev/terraform-provider-orionbelt/internal/compliance"
)

var _ datasource.DataSourceWithConfigure = (*accessReviewDataSource)(nil)

// accessReviewDataSource lists who can reach what right now, and which of
// those grants break the compliance profile. Export it on a schedule as
// access review evidence.
type accessReviewDataSource struct {
	data *providerData
}

type accessReviewModel struct {
	MachineIDs    []types.String  `tfsdk:"machine_ids"`
	AnomalyLimit  types.Int64     `tfsdk:"anomaly_limit"`
	AnomalyUserID types.String    `tfsdk:"anomaly_user_id"`
	GeneratedAt   types.String    `tfsdk:"generated_at"`
	Frameworks    []types.String  `tfsdk:"frameworks"`
	Entries       []accessEntry   `tfsdk:"entries"`
	Findings      []accessFinding `tfsdk:"findings"`
	Compliant     types.Bool      `tfsdk:"compliant"`
	Anomalies     []anomalyModel  `tfsdk:"anomalies"`
	AnomalyCount  types.Int64     `tfsdk:"anomaly_count"`
}

// anomalyModel maps a single sdk.AccessAnomaly to Terraform state.
type anomalyModel struct {
	ID         types.String `tfsdk:"id"`
	Kind       types.String `tfsdk:"kind"`
	Signal     types.String `tfsdk:"signal"`
	UserID     types.String `tfsdk:"user_id"`
	MachineID  types.String `tfsdk:"machine_id"`
	Machine    types.String `tfsdk:"machine"`
	RemoteUser types.String `tfsdk:"remote_user"`
	SessionID  types.String `tfsdk:"session_id"`
	IPAddress  types.String `tfsdk:"ip_address"`
	FlaggedAt  types.String `tfsdk:"flagged_at"`
}

type accessEntry struct {
	UserID      types.String   `tfsdk:"user_id"`
	Username    types.String   `tfsdk:"username"`
	MachineID   types.String   `tfsdk:"machine_id"`
	MachineName types.String   `tfsdk:"machine_name"`
	AccessType  types.String   `tfsdk:"access_type"`
	RemoteUsers []types.String `tfsdk:"remote_users"`
	Source      types.String   `tfsdk:"source"`
	ExpiresAt   types.String   `tfsdk:"expires_at"`
}

type accessFinding struct {
	Username    types.String `tfsdk:"username"`
	MachineName types.String `tfsdk:"machine_name"`
	Rule        types.String `tfsdk:"rule"`
	Message     types.String `tfsdk:"message"`
	Controls    types.String `tfsdk:"controls"`
}

func newAccessReviewDataSource() datasource.DataSource {
	return &accessReviewDataSource{}
}

func (d *accessReviewDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_review"
}

func (d *accessReviewDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	entry := map[string]schema.Attribute{
		"user_id":      schema.StringAttribute{Computed: true},
		"username":     schema.StringAttribute{Computed: true},
		"machine_id":   schema.StringAttribute{Computed: true},
		"machine_name": schema.StringAttribute{Computed: true},
		"access_type":  schema.StringAttribute{Computed: true, Description: `ssh, scp, rdp, vnc, k8s, or "*" from a role.`},
		"remote_users": schema.ListAttribute{Computed: true, ElementType: types.StringType},
		"source":       schema.StringAttribute{Computed: true, Description: `"role:<role>" or "permission:<grant id>".`},
		"expires_at":   schema.StringAttribute{Computed: true},
	}
	finding := map[string]schema.Attribute{
		"username":     schema.StringAttribute{Computed: true},
		"machine_name": schema.StringAttribute{Computed: true},
		"rule":         schema.StringAttribute{Computed: true},
		"message":      schema.StringAttribute{Computed: true},
		"controls":     schema.StringAttribute{Computed: true},
	}
	anomaly := map[string]schema.Attribute{
		"id":          schema.StringAttribute{Computed: true},
		"kind":        schema.StringAttribute{Computed: true, Description: "first_time_access or off_hours."},
		"signal":      schema.StringAttribute{Computed: true, Description: "What triggered the flag."},
		"user_id":     schema.StringAttribute{Computed: true},
		"machine_id":  schema.StringAttribute{Computed: true},
		"machine":     schema.StringAttribute{Computed: true},
		"remote_user": schema.StringAttribute{Computed: true},
		"session_id":  schema.StringAttribute{Computed: true},
		"ip_address":  schema.StringAttribute{Computed: true},
		"flagged_at":  schema.StringAttribute{Computed: true},
	}
	resp.Schema = schema.Schema{
		Description: "Effective access across machines, checked live against the provider's compliance frameworks. " +
			"Unlike plan-time checks this also sees grants made outside Terraform.",
		Attributes: map[string]schema.Attribute{
			"machine_ids": schema.ListAttribute{
				Description: "Machines to review. Default: every machine.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"anomaly_limit": schema.Int64Attribute{
				Description: "Maximum number of anomalies to fetch. Default: 100.",
				Optional:    true,
			},
			"anomaly_user_id": schema.StringAttribute{
				Description: "Narrow anomaly results to a single user ID.",
				Optional:    true,
			},
			"generated_at": schema.StringAttribute{Computed: true},
			"frameworks":   schema.ListAttribute{Computed: true, ElementType: types.StringType},
			"entries": schema.ListNestedAttribute{
				Computed:     true,
				NestedObject: schema.NestedAttributeObject{Attributes: entry},
			},
			"findings": schema.ListNestedAttribute{
				Computed:     true,
				NestedObject: schema.NestedAttributeObject{Attributes: finding},
			},
			"compliant": schema.BoolAttribute{Computed: true, Description: "True when there are no findings."},
			"anomalies": schema.ListNestedAttribute{
				Computed:     true,
				Description:  "Sessions flagged as unusual by the gateway's anomaly detector.",
				NestedObject: schema.NestedAttributeObject{Attributes: anomaly},
			},
			"anomaly_count": schema.Int64Attribute{
				Computed:    true,
				Description: "Number of anomalies returned, useful as a compliance counter.",
			},
		},
	}
}

func (d *accessReviewDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *accessReviewDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireClient(d.data, &resp.Diagnostics) {
		return
	}
	var cfg accessReviewModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	machineIDs := stringValues(cfg.MachineIDs)
	if len(machineIDs) == 0 {
		machines, err := d.data.client.ListMachines(ctx)
		if err != nil {
			resp.Diagnostics.AddError("Cannot list machines", err.Error())
			return
		}
		if len(machines) >= listCap {
			resp.Diagnostics.AddError("Too many machines to review",
				fmt.Sprintf("The gateway lists at most %d machines, so a review of \"every machine\" could miss some and still report compliant. "+
					"Set machine_ids, e.g. split the review by orionbelt_agent resources.", listCap))
			return
		}
		for _, m := range machines {
			machineIDs = append(machineIDs, m.ID)
		}
	}
	sort.Strings(machineIDs)

	var access []sdk.EffectiveAccess
	for _, id := range machineIDs {
		got, err := d.data.client.EffectivePermissions(ctx, "", id)
		if isNotFound(err) {
			resp.Diagnostics.AddError("Cannot read effective access",
				fmt.Sprintf("machine %s: not found. Either the machine was deleted or the gateway is older than the "+
					"effective-access API (/api/v1/admin/permissions/effective, added after v1.4.0); upgrade the gateway.", id))
			return
		}
		if err != nil {
			resp.Diagnostics.AddError("Cannot read effective access", fmt.Sprintf("machine %s: %v", id, err))
			return
		}
		access = append(access, got...)
	}

	// Resolve anomaly fetch parameters from config, falling back to defaults.
	anomalyLimit := int64(100)
	if !cfg.AnomalyLimit.IsNull() && !cfg.AnomalyLimit.IsUnknown() {
		anomalyLimit = cfg.AnomalyLimit.ValueInt64()
	}
	anomalyUserID := ""
	if !cfg.AnomalyUserID.IsNull() && !cfg.AnomalyUserID.IsUnknown() {
		anomalyUserID = cfg.AnomalyUserID.ValueString()
	}
	anomalies, err := d.data.client.ListAnomalies(ctx, int(anomalyLimit), anomalyUserID)
	if err != nil {
		resp.Diagnostics.AddError("Cannot list anomalies", err.Error())
		return
	}

	now := time.Now().UTC()
	out := accessReviewModel{
		MachineIDs:    cfg.MachineIDs,
		AnomalyLimit:  cfg.AnomalyLimit,
		AnomalyUserID: cfg.AnomalyUserID,
		GeneratedAt:   types.StringValue(now.Format(time.RFC3339)),
		Frameworks:    stringList(d.data.profile.Frameworks),
		Entries:       []accessEntry{},
		Findings:      []accessFinding{},
		Anomalies:     []anomalyModel{},
	}
	for _, a := range access {
		out.Entries = append(out.Entries, accessEntry{
			UserID:      types.StringValue(a.UserID),
			Username:    types.StringValue(a.Username),
			MachineID:   types.StringValue(a.MachineID),
			MachineName: types.StringValue(a.MachineName),
			AccessType:  types.StringValue(a.AccessType),
			RemoteUsers: stringList(a.RemoteUsers),
			Source:      types.StringValue(a.Source),
			ExpiresAt:   formatExpiry(a.ExpiresAt),
		})
		out.Findings = append(out.Findings, reviewFindings(d.data.profile, a, now)...)
	}
	out.Compliant = types.BoolValue(len(out.Findings) == 0)
	for _, an := range anomalies {
		out.Anomalies = append(out.Anomalies, anomalyModel{
			ID:         types.StringValue(an.ID),
			Kind:       types.StringValue(an.Kind),
			Signal:     types.StringValue(an.Signal),
			UserID:     types.StringValue(an.UserID),
			MachineID:  types.StringValue(an.MachineID),
			Machine:    types.StringValue(an.Machine),
			RemoteUser: types.StringValue(an.RemoteUser),
			SessionID:  types.StringValue(an.SessionID),
			IPAddress:  types.StringValue(an.IPAddress),
			FlaggedAt:  types.StringValue(an.FlaggedAt.UTC().Format(time.RFC3339)),
		})
	}
	out.AnomalyCount = types.Int64Value(int64(len(anomalies)))
	resp.Diagnostics.Append(resp.State.Set(ctx, out)...)
}

// reviewFindings checks grants only. Roles are reviewed through the user
// resources.
func reviewFindings(p compliance.Profile, a sdk.EffectiveAccess, now time.Time) []accessFinding {
	if !strings.HasPrefix(a.Source, "permission:") {
		return nil
	}
	var out []accessFinding
	grant := compliance.Grant{AccessType: a.AccessType, RemoteUsers: a.RemoteUsers, ExpiresAt: a.ExpiresAt}
	for _, v := range p.CheckGrant(grant, now) {
		out = append(out, accessFinding{
			Username:    types.StringValue(a.Username),
			MachineName: types.StringValue(a.MachineName),
			Rule:        types.StringValue(v.Rule),
			Message:     types.StringValue(v.Message),
			Controls:    types.StringValue(v.Controls),
		})
	}
	return out
}
