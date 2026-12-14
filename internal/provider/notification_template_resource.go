package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ resource.ResourceWithConfigure   = (*notificationTemplateResource)(nil)
	_ resource.ResourceWithImportState = (*notificationTemplateResource)(nil)
)

// notificationTemplateResource overrides the notification copy for one event
// type. Destroying it removes the override and reverts the event to its
// built-in default.
type notificationTemplateResource struct {
	data *providerData
}

type notificationTemplateModel struct {
	ID    types.String `tfsdk:"id"`
	Event types.String `tfsdk:"event"`
	Title types.String `tfsdk:"title"`
	Body  types.String `tfsdk:"body"`
}

func newNotificationTemplateResource() resource.Resource {
	return &notificationTemplateResource{}
}

func (r *notificationTemplateResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_notification_template"
}

func (r *notificationTemplateResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Overrides the subject and body for one notification event type. Deleting the resource reverts the event to its built-in copy.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"event": schema.StringAttribute{
				Required:      true,
				Description:   "Event type this template targets, e.g. access_request.approved. Changing this replaces the resource.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"title": schema.StringAttribute{
				Required:    true,
				Description: "Notification subject line. May contain event-specific placeholders.",
			},
			"body": schema.StringAttribute{
				Required:    true,
				Description: "Notification body. May contain event-specific placeholders.",
			},
		},
	}
}

func (r *notificationTemplateResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *notificationTemplateResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan notificationTemplateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	saved, err := r.data.client.PutNotificationTemplate(ctx, plan.Event.ValueString(), toNotificationTemplate(plan))
	if err != nil {
		resp.Diagnostics.AddError("Cannot save notification template", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, fromNotificationTemplate(saved))...)
}

func (r *notificationTemplateResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan notificationTemplateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	saved, err := r.data.client.PutNotificationTemplate(ctx, plan.Event.ValueString(), toNotificationTemplate(plan))
	if err != nil {
		resp.Diagnostics.AddError("Cannot update notification template", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, fromNotificationTemplate(saved))...)
}

// Read uses ListNotificationTemplates because there is no single-item GET.
// If the entry is no longer customized (e.g. deleted out of band), the
// resource is removed from state so Terraform plans a re-create.
func (r *notificationTemplateResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state notificationTemplateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	entries, err := r.data.client.ListNotificationTemplates(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot list notification templates", err.Error())
		return
	}

	event := state.Event.ValueString()
	for _, e := range entries {
		if e.EventType != event {
			continue
		}
		if !e.Customized {
			// Override was removed out of band; remove from state so the
			// next plan schedules a re-create.
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, fromNotificationTemplate(&e.NotificationTemplate))...)
		return
	}
	// Event type not known to the gateway — remove from state.
	resp.State.RemoveResource(ctx)
}

func (r *notificationTemplateResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state notificationTemplateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.data.client.DeleteNotificationTemplate(ctx, state.Event.ValueString()); err != nil {
		resp.Diagnostics.AddError("Cannot delete notification template", err.Error())
	}
}

func (r *notificationTemplateResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	event := req.ID
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), event)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("event"), event)...)
}

func toNotificationTemplate(m notificationTemplateModel) sdk.NotificationTemplate {
	return sdk.NotificationTemplate{
		EventType: m.Event.ValueString(),
		Title:     m.Title.ValueString(),
		Body:      m.Body.ValueString(),
	}
}

func fromNotificationTemplate(t *sdk.NotificationTemplate) notificationTemplateModel {
	return notificationTemplateModel{
		ID:    types.StringValue(t.EventType),
		Event: types.StringValue(t.EventType),
		Title: types.StringValue(t.Title),
		Body:  types.StringValue(t.Body),
	}
}
