package provider

import (
	"context"

	"github.com/dfns/terraform-provider-glide/internal/governance"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure   = &AccessRuleResource{}
	_ resource.ResourceWithImportState = &AccessRuleResource{}
)

type AccessRuleResource struct {
	governanceResource
}

type accessRuleModel struct {
	ID                 types.String             `tfsdk:"id"`
	Name               string                   `tfsdk:"name"`
	Description        string                   `tfsdk:"description"`
	MaxDurationSeconds int32                    `tfsdk:"max_duration_seconds"`
	RequesterGroups    []string                 `tfsdk:"requester_groups"`
	ApproverGroups     []string                 `tfsdk:"approver_groups"`
	ApproverUsers      []string                 `tfsdk:"approver_users"`
	TargetProviderID   string                   `tfsdk:"target_provider_id"`
	Target             map[string]argumentModel `tfsdk:"target"`
}

type argumentModel struct {
	Values    []string            `tfsdk:"values"`
	Groupings map[string][]string `tfsdk:"groupings"`
}

func NewAccessRuleResource() resource.Resource {
	return &AccessRuleResource{}
}

func (r *AccessRuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_rule"
}

func (r *AccessRuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	emptySet := setdefault.StaticValue(types.SetValueMust(types.StringType, nil))
	noNulls := []validator.Set{setvalidator.NoNullValues()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An access rule controls who can request access to what, and who approves the requests. " +
			"Updating a rule creates a new version of it in Glide, and destroying it archives it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "ID of the access rule, such as `rul_28w2Eebt2Q8nFQJ2dKa1FTE9X0J`.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Name of the access rule, shown to the users who can request it.",
				Required:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "Description of the access rule, shown to the users who can request it.",
				Required:            true,
			},
			"max_duration_seconds": schema.Int32Attribute{
				MarkdownDescription: "Longest access a request can ask for, in seconds. Glide accepts 60 to 7776000 (90 days).",
				Required:            true,
			},
			"requester_groups": schema.SetAttribute{
				MarkdownDescription: "IDs of the groups whose members can request the access rule.",
				ElementType:         types.StringType,
				Required:            true,
				Validators:          noNulls,
			},
			"approver_groups": schema.SetAttribute{
				MarkdownDescription: "IDs of the groups whose members can approve requests. Requests need no approval when " +
					"neither `approver_groups` nor `approver_users` names anyone.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptySet,
				Validators:  noNulls,
			},
			"approver_users": schema.SetAttribute{
				MarkdownDescription: "IDs of the users who can approve requests.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             emptySet,
				Validators:          noNulls,
			},
			"target_provider_id": schema.StringAttribute{
				MarkdownDescription: "ID of the access provider the rule grants access through, such as `aws-sso-v2` or the `id` of a `glide_access_provider`.",
				Required:            true,
			},
			"target": schema.MapNestedAttribute{
				MarkdownDescription: "Arguments of the target provider, keyed by argument ID such as `accountId`. " +
					"Each argument needs at least one value or grouping option.",
				Required:   true,
				Validators: []validator.Map{mapvalidator.NoNullValues()},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"values": schema.SetAttribute{
							MarkdownDescription: "Values a request can choose from, such as AWS account IDs.",
							ElementType:         types.StringType,
							Optional:            true,
							Computed:            true,
							Default:             emptySet,
							Validators:          noNulls,
						},
						"groupings": schema.MapAttribute{
							MarkdownDescription: "Options by grouping ID, such as `organizationalUnit` IDs for the `accountId` argument " +
								"of `aws-sso-v2`. Glide offers their current members when access is requested.",
							ElementType: types.SetType{ElemType: types.StringType},
							Optional:    true,
							Computed:    true,
							Default:     mapdefault.StaticValue(types.MapValueMust(types.SetType{ElemType: types.StringType}, nil)),
							// Glide drops a grouping without options, so the rule would never match its configuration.
							Validators: []validator.Map{
								mapvalidator.NoNullValues(),
								mapvalidator.ValueSetsAre(setvalidator.SizeAtLeast(1), setvalidator.NoNullValues()),
							},
						},
					},
				},
			},
		},
	}
}

func (r *AccessRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan accessRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.GovCreateAccessRuleWithResponse(ctx, plan.request())
	if err == nil && res.JSON201 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to create access rule", err.Error())
		return
	}
	// State comes from Glide's answer rather than the plan, so OpenTofu checks that the rule round-trips.
	resp.Diagnostics.Append(resp.State.Set(ctx, ruleFromAPI(res.JSON201))...)
}

func (r *AccessRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var id string
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A 404 is an error rather than a deletion: Glide never deletes rules, so it means the provider points at the wrong
	// API or read before the rule reached the index Glide reads from.
	res, err := r.client.GovGetAccessRuleWithResponse(ctx, id)
	if err == nil && res.JSON200 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read access rule", err.Error())
		return
	}
	// Archiving is how Glide deletes a rule, and archived rules cannot be restored.
	if res.JSON200.Status == governance.AccessRuleStatusARCHIVED {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, ruleFromAPI(res.JSON200))...)
}

func (r *AccessRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan accessRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.GovUpdateAccessRuleWithResponse(ctx, plan.ID.ValueString(), plan.request())
	if err == nil && res.JSON200 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to update access rule", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, ruleFromAPI(res.JSON200))...)
}

func (r *AccessRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var id string
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.GovArchiveAccessRuleWithResponse(ctx, id)
	if err == nil && res.JSON200 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to archive access rule", err.Error())
	}
}

func (r *AccessRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m accessRuleModel) request() governance.CreateAccessRuleRequestBody {
	body := governance.CreateAccessRuleRequestBody{
		Name:            m.Name,
		Description:     m.Description,
		Groups:          m.RequesterGroups,
		Approval:        governance.ApproverConfig{Groups: &m.ApproverGroups, Users: &m.ApproverUsers},
		TimeConstraints: governance.TimeConstraints{MaxDurationSeconds: int(m.MaxDurationSeconds)},
		Target: governance.CreateAccessRuleTarget{
			ProviderId: m.TargetProviderID,
			With:       make(map[string]governance.CreateAccessRuleTargetDetailArguments, len(m.Target)),
		},
	}
	for id, arg := range m.Target {
		body.Target.With[id] = governance.CreateAccessRuleTargetDetailArguments{Values: arg.Values, Groupings: arg.Groupings}
	}
	return body
}

func ruleFromAPI(rule *governance.AccessRuleDetail) accessRuleModel {
	m := accessRuleModel{
		ID:                 types.StringValue(rule.ID),
		Name:               rule.Name,
		Description:        rule.Description,
		MaxDurationSeconds: int32(rule.TimeConstraints.MaxDurationSeconds),
		RequesterGroups:    rule.Groups,
		ApproverGroups:     []string{},
		ApproverUsers:      []string{},
		TargetProviderID:   rule.Target.Provider.Id,
		Target:             make(map[string]argumentModel, len(rule.Target.With)),
	}
	if rule.Approval.Groups != nil {
		m.ApproverGroups = *rule.Approval.Groups
	}
	if rule.Approval.Users != nil {
		m.ApproverUsers = *rule.Approval.Users
	}
	for id, arg := range rule.Target.With {
		m.Target[id] = argumentModel{Values: arg.Values, Groupings: arg.Groupings}
	}
	return m
}
