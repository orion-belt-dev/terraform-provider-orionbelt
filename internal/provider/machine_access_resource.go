package provider

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

var (
	_ resource.ResourceWithConfigure   = (*machineAccessResource)(nil)
	_ resource.ResourceWithImportState = (*machineAccessResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*machineAccessResource)(nil)
	_ resource.ResourceWithIdentity    = (*machineAccessResource)(nil)
)

// machineAccessResource owns every standing grant on one machine. Grants
// made outside Terraform show up as drift and are revoked on apply.
type machineAccessResource struct {
	data *providerData
}

type machineAccessModel struct {
	ID        types.String `tfsdk:"id"`
	MachineID types.String `tfsdk:"machine_id"`
	Grants    []grantModel `tfsdk:"grant"`
}

type grantModel struct {
	UserID      types.String `tfsdk:"user_id"`
	AccessType  types.String `tfsdk:"access_type"`
	RemoteUsers types.Set    `tfsdk:"remote_users"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
}

// machineAccessIdentityModel identifies the resource by its machine, since
// there is at most one orionbelt_machine_access per machine.
type machineAccessIdentityModel struct {
	MachineID types.String `tfsdk:"machine_id"`
}

func newMachineAccessResource() resource.Resource {
	return &machineAccessResource{}
}

func (r *machineAccessResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_machine_access"
}

func (r *machineAccessResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The complete list of standing grants on one machine. Any other grant on the machine is revoked. " +
			"Roles (admin, operator) and approved just-in-time requests are not grants and are not affected.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"machine_id": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
		},
		Blocks: map[string]schema.Block{
			"grant": schema.ListNestedBlock{
				Description: "One grant. Each user_id and access_type pair may appear once.",
				NestedObject: schema.NestedBlockObject{
					Attributes: map[string]schema.Attribute{
						"user_id": schema.StringAttribute{Required: true},
						"access_type": schema.StringAttribute{
							Required:   true,
							Validators: []validator.String{stringvalidator.OneOf(accessTypes...)},
						},
						"remote_users": schema.SetAttribute{
							ElementType: types.StringType,
							Optional:    true,
							Validators:  []validator.Set{setvalidator.SizeAtLeast(1)},
						},
						"expires_at": schema.StringAttribute{
							Description: "RFC 3339 time the grant stops working. Null means never.",
							Optional:    true,
						},
					},
				},
			},
		},
	}
}

func (r *machineAccessResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"machine_id": identityschema.StringAttribute{RequiredForImport: true},
		},
	}
}

func (r *machineAccessResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *machineAccessResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || r.data == nil {
		return
	}
	var plan machineAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.checkGrants(ctx, &resp.Diagnostics, plan.Grants)
}

func (r *machineAccessResource) checkGrants(ctx context.Context, diags *diag.Diagnostics, grants []grantModel) {
	now := time.Now()
	seen := map[string]bool{}
	for i, g := range grants {
		at := path.Root("grant").AtListIndex(i)
		if !g.UserID.IsUnknown() && !g.AccessType.IsUnknown() {
			key := grantKey(g.UserID.ValueString(), g.AccessType.ValueString())
			if seen[key] {
				diags.AddAttributeError(at, "Duplicate grant",
					fmt.Sprintf("user %s already has a %s grant in this block", g.UserID.ValueString(), g.AccessType.ValueString()))
			}
			seen[key] = true
		}
		checkGrant(ctx, diags, at, r.data.profile, g.AccessType, g.RemoteUsers, g.ExpiresAt, now)
	}
}

func (r *machineAccessResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var plan machineAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = plan.MachineID
	if err := r.refresh(ctx, &plan); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list machine permissions", err)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, machineAccessIdentityModel{MachineID: plan.MachineID})...)
}

func (r *machineAccessResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state machineAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := r.refresh(ctx, &state)
	if isNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list machine permissions", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, machineAccessIdentityModel{MachineID: state.MachineID})...)
}

func (r *machineAccessResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var plan machineAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.refresh(ctx, &plan); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list machine permissions", err)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, machineAccessIdentityModel{MachineID: plan.MachineID})...)
}

func (r *machineAccessResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireClient(r.data, &resp.Diagnostics) {
		return
	}
	var state machineAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state.Grants = nil
	r.apply(ctx, state, &resp.Diagnostics)
}

// ImportState takes the machine ID, either as the import ID or as the
// machine_id identity attribute.
func (r *machineAccessResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	machineID := types.StringValue(req.ID)
	if req.ID == "" {
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("machine_id"), &machineID)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), machineID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("machine_id"), machineID)...)
}

// apply makes the machine's grants match want: it updates grants that
// changed, creates missing ones and revokes everything else. Creates and
// revokes use the bulk API when the gateway supports it (1.5.0+), falling
// back to single calls on 404. Revocations run last so a failed grant never
// leaves the machine with less access than before by accident.
func (r *machineAccessResource) apply(ctx context.Context, want machineAccessModel, diags *diag.Diagnostics) {
	r.checkGrants(ctx, diags, want.Grants)
	if diags.HasError() {
		return
	}

	machineID := want.MachineID.ValueString()
	current, err := r.data.client.GetMachinePermissions(ctx, machineID)
	if err != nil {
		addAPIError(diags, "Cannot list machine permissions", err)
		return
	}
	byKey := map[string]sdk.Permission{}
	for _, p := range current {
		byKey[grantKey(p.UserID, p.AccessType)] = p
	}

	keep := map[string]bool{}
	var toCreate []grantModel
	createIdx := map[string]int{} // grantKey → index in want.Grants for attribute errors
	for i, g := range want.Grants {
		key := grantKey(g.UserID.ValueString(), g.AccessType.ValueString())
		keep[key] = true
		existing, ok := byKey[key]
		if !ok {
			createIdx[key] = i
			toCreate = append(toCreate, g)
			continue
		}
		if !grantMatches(ctx, existing, g) {
			r.updateGrant(ctx, existing.ID, g, diags)
		}
	}
	if diags.HasError() {
		return
	}
	r.bulkCreate(ctx, machineID, toCreate, createIdx, diags)
	if diags.HasError() {
		return
	}

	var revokeIDs []string
	revokeMeta := map[string]sdk.Permission{}
	for key, p := range byKey {
		if keep[key] {
			continue
		}
		revokeIDs = append(revokeIDs, p.ID)
		revokeMeta[p.ID] = p
	}
	r.bulkRevoke(ctx, revokeIDs, revokeMeta, diags)
}

// bulkCreate groups new grants by (access_type, remote_users, expires_at) and
// sends one BulkGrantPermissions call per group. A 404 means the gateway is
// older than 1.5.0, so each grant is created individually.
func (r *machineAccessResource) bulkCreate(ctx context.Context, machineID string, grants []grantModel, createIdx map[string]int, diags *diag.Diagnostics) {
	if len(grants) == 0 {
		return
	}
	type groupKey struct {
		accessType string
		users      string
		expires    string
	}
	groups := map[groupKey][]grantModel{}
	groupUsers := map[groupKey][]string{}
	for _, g := range grants {
		users, d := setStrings(ctx, g.RemoteUsers)
		diags.Append(d...)
		if d.HasError() {
			return
		}
		sorted := slices.Clone(users)
		sort.Strings(sorted)
		gk := groupKey{
			accessType: g.AccessType.ValueString(),
			users:      strings.Join(sorted, ","),
			expires:    expiryRequestValue(g.ExpiresAt),
		}
		groups[gk] = append(groups[gk], g)
		groupUsers[gk] = users
	}

	for gk, members := range groups {
		userIDs := make([]string, 0, len(members))
		for _, g := range members {
			userIDs = append(userIDs, g.UserID.ValueString())
		}
		result, err := r.data.client.BulkGrantPermissions(ctx, sdk.BulkGrantRequest{
			UserIDs:     userIDs,
			MachineIDs:  []string{machineID},
			AccessType:  gk.accessType,
			RemoteUsers: groupUsers[gk],
			ExpiresAt:   gk.expires,
		})
		if isNotFound(err) {
			for _, g := range members {
				r.createGrant(ctx, machineID, g, diags)
			}
			continue
		}
		if err != nil {
			addAPIError(diags, "Cannot bulk-grant permissions", err)
			continue
		}
		for _, f := range result.Failed {
			key := grantKey(f.UserID, gk.accessType)
			at := path.Root("grant")
			if i, ok := createIdx[key]; ok {
				at = at.AtListIndex(i)
			}
			diags.AddAttributeError(at, "Cannot grant permission",
				fmt.Sprintf("user %s, %s: %s", f.UserID, gk.accessType, f.Error))
		}
	}
}

func (r *machineAccessResource) bulkRevoke(ctx context.Context, ids []string, meta map[string]sdk.Permission, diags *diag.Diagnostics) {
	if len(ids) == 0 {
		return
	}
	result, err := r.data.client.BulkRevokePermissions(ctx, ids)
	if isNotFound(err) {
		for _, id := range ids {
			p := meta[id]
			if err := r.data.client.RevokePermission(ctx, id); err != nil && !isNotFound(err) {
				diags.AddError("Cannot revoke permission",
					fmt.Sprintf("permission %s (user %s, %s): %v", id, p.UserID, p.AccessType, err))
			}
		}
		return
	}
	if err != nil {
		addAPIError(diags, "Cannot bulk-revoke permissions", err)
		return
	}
	for _, f := range result.Failed {
		id := f.PermissionID
		p := meta[id]
		diags.AddError("Cannot revoke permission",
			fmt.Sprintf("permission %s (user %s, %s): %s", id, p.UserID, p.AccessType, f.Error))
	}
}

func (r *machineAccessResource) createGrant(ctx context.Context, machineID string, g grantModel, diags *diag.Diagnostics) {
	users, d := setStrings(ctx, g.RemoteUsers)
	diags.Append(d...)
	_, err := r.data.client.GrantPermission(ctx, sdk.GrantPermissionRequest{
		UserID:      g.UserID.ValueString(),
		MachineID:   machineID,
		AccessType:  g.AccessType.ValueString(),
		RemoteUsers: users,
		ExpiresAt:   expiryRequestValue(g.ExpiresAt),
	})
	if err != nil {
		diags.AddError("Cannot grant permission",
			fmt.Sprintf("user %s, %s: %v", g.UserID.ValueString(), g.AccessType.ValueString(), err))
	}
}

func (r *machineAccessResource) updateGrant(ctx context.Context, permID string, g grantModel, diags *diag.Diagnostics) {
	users, d := setStrings(ctx, g.RemoteUsers)
	diags.Append(d...)
	_, err := patchGrant(ctx, r.data.client, permID, users, g.ExpiresAt)
	if err != nil {
		diags.AddError("Cannot update permission",
			fmt.Sprintf("permission %s (user %s, %s): %v", permID, g.UserID.ValueString(), g.AccessType.ValueString(), err))
	}
}

// refresh replaces m.Grants with what the gateway holds. Grants keep the
// order of the prior list so a plan only shows real changes; grants Terraform
// does not know about are appended, sorted, so they show up as drift.
func (r *machineAccessResource) refresh(ctx context.Context, m *machineAccessModel) error {
	perms, err := readRetryValue(ctx, func(ctx context.Context) ([]sdk.Permission, error) {
		return r.data.client.GetMachinePermissions(ctx, m.MachineID.ValueString())
	})
	if err != nil {
		return err
	}

	byKey := map[string]sdk.Permission{}
	for _, p := range perms {
		byKey[grantKey(p.UserID, p.AccessType)] = p
	}

	var grants []grantModel
	for _, prior := range m.Grants {
		key := grantKey(prior.UserID.ValueString(), prior.AccessType.ValueString())
		p, ok := byKey[key]
		if !ok {
			continue
		}
		grants = append(grants, permissionToGrant(p, prior))
		delete(byKey, key)
	}

	var unknownKeys []string
	for key := range byKey {
		unknownKeys = append(unknownKeys, key)
	}
	sort.Strings(unknownKeys)
	for _, key := range unknownKeys {
		grants = append(grants, permissionToGrant(byKey[key], grantModel{}))
	}

	m.Grants = grants
	return nil
}

func permissionToGrant(p sdk.Permission, prior grantModel) grantModel {
	return grantModel{
		UserID:      types.StringValue(p.UserID),
		AccessType:  types.StringValue(p.AccessType),
		RemoteUsers: stringSet(p.RemoteUsers),
		ExpiresAt:   expiryValue(p.ExpiresAt, prior.ExpiresAt),
	}
}

func grantMatches(ctx context.Context, p sdk.Permission, g grantModel) bool {
	want, _ := setStrings(ctx, g.RemoteUsers)
	have := slices.Clone(p.RemoteUsers)
	sort.Strings(want)
	sort.Strings(have)
	if !slices.Equal(want, have) {
		return false
	}
	if g.ExpiresAt.IsNull() {
		return p.ExpiresAt == nil
	}
	return sameInstant(g.ExpiresAt.ValueString(), p.ExpiresAt)
}

func grantKey(userID, accessType string) string {
	return userID + "|" + accessType
}
