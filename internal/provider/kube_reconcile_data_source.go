package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var _ datasource.DataSourceWithConfigure = (*kubeReconcileDataSource)(nil)

// kubeReconcileDataSource performs a dry-run Kubernetes reconcile and exposes
// the binding drift without applying any changes.
type kubeReconcileDataSource struct {
	data *providerData
}

type kubeReconcileModel struct {
	MachineID types.String   `tfsdk:"machine_id"`
	DryRun    types.Bool     `tfsdk:"dry_run"`
	InSync    types.Bool     `tfsdk:"in_sync"`
	Plan      *kubePlanModel `tfsdk:"plan"`
}

type kubePlanModel struct {
	Create []kubeBindingModel `tfsdk:"create"`
	Update []kubeBindingModel `tfsdk:"update"`
	Delete []kubeBindingModel `tfsdk:"delete"`
}

// kubeBindingModel maps one sdk.KubeBinding to Terraform state.
type kubeBindingModel struct {
	Name         types.String `tfsdk:"name"`
	Namespace    types.String `tfsdk:"namespace"`
	ClusterRole  types.String `tfsdk:"cluster_role"`
	Subject      types.String `tfsdk:"subject"`
	User         types.String `tfsdk:"user"`
	PermissionID types.String `tfsdk:"permission_id"`
	ExpiresAt    types.String `tfsdk:"expires_at"`
}

func newKubeReconcileDataSource() datasource.DataSource {
	return &kubeReconcileDataSource{}
}

func (d *kubeReconcileDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_kube_reconcile"
}

func (d *kubeReconcileDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	binding := map[string]schema.Attribute{
		"name":          schema.StringAttribute{Computed: true},
		"namespace":     schema.StringAttribute{Computed: true, Description: "Empty for ClusterRoleBindings."},
		"cluster_role":  schema.StringAttribute{Computed: true},
		"subject":       schema.StringAttribute{Computed: true},
		"user":          schema.StringAttribute{Computed: true},
		"permission_id": schema.StringAttribute{Computed: true},
		"expires_at":    schema.StringAttribute{Computed: true},
	}
	plan := map[string]schema.Attribute{
		"create": schema.ListNestedAttribute{
			Computed:     true,
			Description:  "Bindings the reconcile would create.",
			NestedObject: schema.NestedAttributeObject{Attributes: binding},
		},
		"update": schema.ListNestedAttribute{
			Computed:     true,
			Description:  "Bindings the reconcile would update.",
			NestedObject: schema.NestedAttributeObject{Attributes: binding},
		},
		"delete": schema.ListNestedAttribute{
			Computed:     true,
			Description:  "Bindings the reconcile would delete.",
			NestedObject: schema.NestedAttributeObject{Attributes: binding},
		},
	}
	resp.Schema = schema.Schema{
		Description: "Dry-run Kubernetes binding reconcile for a machine. " +
			"Reports drift between grants and RoleBindings without applying any changes.",
		Attributes: map[string]schema.Attribute{
			"machine_id": schema.StringAttribute{
				Required:    true,
				Description: "Machine ID of the Kubernetes cluster agent.",
			},
			"dry_run": schema.BoolAttribute{
				Computed:    true,
				Description: "Always true: this data source never writes bindings.",
			},
			"in_sync": schema.BoolAttribute{
				Computed:    true,
				Description: "True when grants and cluster bindings match exactly.",
			},
			"plan": schema.SingleNestedAttribute{
				Computed:    true,
				Description: "Binding changes that a live reconcile would apply.",
				Attributes:  plan,
			},
		},
	}
}

func (d *kubeReconcileDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *kubeReconcileDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireClient(d.data, &resp.Diagnostics) {
		return
	}
	var cfg kubeReconcileModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	result, err := d.data.client.KubeReconcile(ctx, cfg.MachineID.ValueString(), true)
	if err != nil {
		resp.Diagnostics.AddError("Cannot dry-run kube reconcile", err.Error())
		return
	}

	out := kubeReconcileModel{
		MachineID: types.StringValue(result.MachineID),
		DryRun:    types.BoolValue(true),
		InSync:    types.BoolValue(result.InSync),
		Plan: &kubePlanModel{
			Create: bindingModels(result.Plan.Create),
			Update: bindingModels(result.Plan.Update),
			Delete: bindingModels(result.Plan.Delete),
		},
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, out)...)
}

func bindingModels(in []sdk.KubeBinding) []kubeBindingModel {
	out := make([]kubeBindingModel, 0, len(in))
	for _, b := range in {
		out = append(out, kubeBindingModel{
			Name:         types.StringValue(b.Name),
			Namespace:    types.StringValue(b.Namespace),
			ClusterRole:  types.StringValue(b.ClusterRole),
			Subject:      types.StringValue(b.Subject),
			User:         types.StringValue(b.User),
			PermissionID: types.StringValue(b.PermissionID),
			ExpiresAt:    formatExpiry(b.ExpiresAt),
		})
	}
	return out
}
