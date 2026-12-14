package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/common"
	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ resource.ResourceWithConfigure   = (*notificationPolicyResource)(nil)
	_ resource.ResourceWithImportState = (*notificationPolicyResource)(nil)
)

// notificationPolicyResource manages the gateway's single notification policy.
// Destroying it resets the policy to DefaultNotificationPolicy (all channels
// allowed, nothing forced).
type notificationPolicyResource struct {
	data *providerData
}

type notificationPolicyModel struct {
	ID              types.String `tfsdk:"id"`
	AllowedChannels types.List   `tfsdk:"allowed_channels"`
	// MandatoryEvents is map[event][]channel — MapAttribute with ListType elem.
	MandatoryEvents types.Map `tfsdk:"mandatory_events"`
}

const notificationPolicyID = "notification-policy"

// mandatoryEventsElemType is the element type for the MandatoryEvents map
// value: a list of channel strings per event.
var mandatoryEventsElemType = types.ListType{ElemType: types.StringType}

func newNotificationPolicyResource() resource.Resource {
	return &notificationPolicyResource{}
}

func (r *notificationPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_notification_policy"
}

func (r *notificationPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Gateway-wide notification policy: which channels users may enable and which event/channel pairs are mandatory. Only one per gateway.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"allowed_channels": schema.ListAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Channels users may enable. Empty list means all known channels are allowed.",
			},
			"mandatory_events": schema.MapAttribute{
				Optional:    true,
				ElementType: mandatoryEventsElemType,
				Description: "Events that are always delivered on specific channels regardless of user preferences. Keys are event types; values are lists of channel names.",
			},
		},
	}
}

func (r *notificationPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *notificationPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan notificationPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.put(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *notificationPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan notificationPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.put(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *notificationPolicyResource) put(ctx context.Context, plan notificationPolicyModel, state *tfsdk.State, diags *diag.Diagnostics) {
	if !requireClient(r.data, diags) {
		return
	}
	policy, d := toNotificationPolicy(ctx, plan)
	diags.Append(d...)
	if diags.HasError() {
		return
	}
	policy.Normalize()
	saved, err := r.data.client.PutNotificationPolicy(ctx, policy)
	if err != nil {
		addAPIError(diags, "Cannot save notification policy", err)
		return
	}
	m, d2 := fromNotificationPolicy(ctx, saved)
	diags.Append(d2...)
	if diags.HasError() {
		return
	}
	diags.Append(state.Set(ctx, m)...)
}

func (r *notificationPolicyResource) Read(ctx context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	result, err := readRetryValue(ctx, func(ctx context.Context) (*sdk.NotificationPolicyResult, error) {
		return r.data.client.GetNotificationPolicy(ctx)
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read notification policy", err)
		return
	}
	m, d := fromNotificationPolicy(ctx, &result.Policy)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

func (r *notificationPolicyResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	def := common.DefaultNotificationPolicy()
	if _, err := r.data.client.PutNotificationPolicy(ctx, *def); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot reset notification policy", err)
	}
}

func (r *notificationPolicyResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), notificationPolicyID)...)
}

func toNotificationPolicy(ctx context.Context, m notificationPolicyModel) (sdk.NotificationPolicy, diag.Diagnostics) {
	var p sdk.NotificationPolicy

	if !m.AllowedChannels.IsNull() && !m.AllowedChannels.IsUnknown() {
		var channels []string
		if d := m.AllowedChannels.ElementsAs(ctx, &channels, false); d.HasError() {
			return p, d
		}
		p.AllowedChannels = channels
	}

	if !m.MandatoryEvents.IsNull() && !m.MandatoryEvents.IsUnknown() {
		events, d := mandatoryEventsFromMap(ctx, m.MandatoryEvents)
		if d.HasError() {
			return p, d
		}
		p.MandatoryEvents = events
	}

	return p, nil
}

func fromNotificationPolicy(ctx context.Context, p *sdk.NotificationPolicy) (notificationPolicyModel, diag.Diagnostics) {
	m := notificationPolicyModel{ID: types.StringValue(notificationPolicyID)}

	channels := p.AllowedChannels
	if len(channels) == 0 {
		m.AllowedChannels = types.ListNull(types.StringType)
	} else {
		listVal, d := types.ListValueFrom(ctx, types.StringType, channels)
		if d.HasError() {
			return m, d
		}
		m.AllowedChannels = listVal
	}

	mapVal, d := mandatoryEventsToMap(ctx, p.MandatoryEvents)
	if d.HasError() {
		return m, d
	}
	m.MandatoryEvents = mapVal

	return m, nil
}

// mandatoryEventsFromMap unpacks a types.Map (elem = list(string)) into
// map[string][]string.
func mandatoryEventsFromMap(ctx context.Context, m types.Map) (map[string][]string, diag.Diagnostics) {
	out := make(map[string][]string, len(m.Elements()))
	for k, v := range m.Elements() {
		list, ok := v.(types.List)
		if !ok {
			var d diag.Diagnostics
			d.AddError("Unexpected element type in mandatory_events", "expected list(string)")
			return nil, d
		}
		var channels []string
		if d := list.ElementsAs(ctx, &channels, false); d.HasError() {
			return nil, d
		}
		out[k] = channels
	}
	return out, nil
}

// mandatoryEventsToMap builds the types.Map for mandatory_events from the
// API's map[string][]string. An empty or nil map becomes a null map so the
// attribute reads back as omitted.
func mandatoryEventsToMap(ctx context.Context, events map[string][]string) (types.Map, diag.Diagnostics) {
	if len(events) == 0 {
		return types.MapNull(mandatoryEventsElemType), nil
	}
	elems := make(map[string]attr.Value, len(events))
	for k, channels := range events {
		listVal, d := types.ListValueFrom(ctx, types.StringType, channels)
		if d.HasError() {
			return types.MapNull(mandatoryEventsElemType), d
		}
		elems[k] = listVal
	}
	return types.MapValue(mandatoryEventsElemType, elems)
}
