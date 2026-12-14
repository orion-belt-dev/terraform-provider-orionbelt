package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ resource.ResourceWithConfigure   = (*ticketPolicyResource)(nil)
	_ resource.ResourceWithImportState = (*ticketPolicyResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*ticketPolicyResource)(nil)
)

// ticketPolicyResource manages the gateway's single change-ticket policy.
// Destroying it resets the policy to its zero value (no ticket required).
type ticketPolicyResource struct {
	data *providerData
}

type ticketPolicyModel struct {
	ID          types.String `tfsdk:"id"`
	Required    types.Bool   `tfsdk:"required"`
	Pattern     types.String `tfsdk:"pattern"`
	URLTemplate types.String `tfsdk:"url_template"`
}

const ticketPolicyID = "ticket-policy"

func newTicketPolicyResource() resource.Resource {
	return &ticketPolicyResource{}
}

func (r *ticketPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ticket_policy"
}

func (r *ticketPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Change-ticket policy that governs whether access requests must name a ticket. Only one per gateway.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"required": schema.BoolAttribute{
				Required:    true,
				Description: "When true, every access request must name a change ticket.",
			},
			"pattern": schema.StringAttribute{
				Optional:    true,
				Description: "RE2 pattern the whole reference must match, e.g. ^[A-Z]+-[0-9]+$. Empty accepts any reference.",
			},
			"url_template": schema.StringAttribute{
				Optional:    true,
				Description: "URL linking a reference to its ticket, with {ticket} as the placeholder.",
			},
		},
	}
}

func (r *ticketPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan validates the planned policy so the user sees domain errors before
// an apply, not after the round-trip to the gateway.
func (r *ticketPolicyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || r.data == nil {
		return
	}
	var plan ticketPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy := toTicketPolicy(plan)
	if err := policy.Validate(); err != nil {
		resp.Diagnostics.AddError("Invalid ticket policy", err.Error())
	}
}

func (r *ticketPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ticketPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.put(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *ticketPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ticketPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.put(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *ticketPolicyResource) put(ctx context.Context, plan ticketPolicyModel, state *tfsdk.State, diags *diag.Diagnostics) {
	if !requireClient(r.data, diags) {
		return
	}
	saved, err := r.data.client.PutTicketPolicy(ctx, toTicketPolicy(plan))
	if err != nil {
		addAPIError(diags, "Cannot save ticket policy", err)
		return
	}
	diags.Append(state.Set(ctx, fromTicketPolicy(saved))...)
}

func (r *ticketPolicyResource) Read(ctx context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	policy, err := readRetryValue(ctx, func(ctx context.Context) (*sdk.TicketPolicy, error) {
		return r.data.client.GetTicketPolicy(ctx)
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read ticket policy", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, fromTicketPolicy(policy))...)
}

func (r *ticketPolicyResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	if _, err := r.data.client.PutTicketPolicy(ctx, sdk.TicketPolicy{}); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot reset ticket policy", err)
	}
}

func (r *ticketPolicyResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), ticketPolicyID)...)
}

func toTicketPolicy(m ticketPolicyModel) sdk.TicketPolicy {
	return sdk.TicketPolicy{
		Required:    m.Required.ValueBool(),
		Pattern:     m.Pattern.ValueString(),
		URLTemplate: m.URLTemplate.ValueString(),
	}
}

func fromTicketPolicy(p *sdk.TicketPolicy) ticketPolicyModel {
	return ticketPolicyModel{
		ID:          types.StringValue(ticketPolicyID),
		Required:    types.BoolValue(p.Required),
		Pattern:     optionalString(p.Pattern),
		URLTemplate: optionalString(p.URLTemplate),
	}
}
