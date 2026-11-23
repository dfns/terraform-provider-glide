package provider

import (
	"context"

	"github.com/dfns/terraform-provider-glide/internal/governance"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure   = &AccessProviderResource{}
	_ resource.ResourceWithImportState = &AccessProviderResource{}
)

type AccessProviderResource struct {
	governanceResource
}

type accessProviderModel struct {
	ID   types.String      `tfsdk:"id"`
	Type string            `tfsdk:"type"`
	With map[string]string `tfsdk:"with"`
}

func NewAccessProviderResource() resource.Resource {
	return &AccessProviderResource{}
}

func (r *AccessProviderResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_provider"
}

func (r *AccessProviderResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "An access provider grants and revokes the access its rules give, such as AWS IAM Identity Center " +
			"assignments. Glide validates its configuration against the live service before storing it, and destroying it " +
			"archives it, which Glide refuses while an access rule that is not archived targets it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "ID of the access provider, such as `prv_28w2Eebt2Q8nFQJ2dKa1FTE9X0J`. Access rules name it in " +
					"`target_provider_id`.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "Type of the access provider, such as `aws-sso`, `aws-iam-jump` or `aws-idc-app`. Changing it " +
					"replaces the provider, which needs `create_before_destroy` while access rules target it.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"with": schema.MapAttribute{
				MarkdownDescription: "Configuration values of the access provider, such as `roleArn` and `jumpRoleArn` for " +
					"`aws-iam-jump`.",
				ElementType: types.StringType,
				Required:    true,
				Validators:  []validator.Map{mapvalidator.NoNullValues()},
			},
		},
	}
}

func (r *AccessProviderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan accessProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.GovCreateProviderWithResponse(ctx, governance.GovCreateProviderJSONRequestBody{Type: plan.Type, With: plan.With})
	if err == nil && res.JSON201 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to create access provider", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, providerFromAPI(res.JSON201))...)
}

func (r *AccessProviderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var id string
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A 404 is an error rather than a deletion: Glide never deletes providers, so it means the provider points at the
	// wrong API.
	res, err := r.client.GovGetProviderWithResponse(ctx, id)
	if err == nil && res.JSON200 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read access provider", err.Error())
		return
	}
	if res.JSON200.Status == governance.AccessProviderStatusARCHIVED {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, providerFromAPI(res.JSON200))...)
}

func (r *AccessProviderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan accessProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.GovUpdateProviderWithResponse(ctx, plan.ID.ValueString(), governance.GovUpdateProviderJSONRequestBody{With: plan.With})
	if err == nil && res.JSON200 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to update access provider", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, providerFromAPI(res.JSON200))...)
}

func (r *AccessProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var id string
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.GovArchiveProviderWithResponse(ctx, id)
	if err == nil && res.JSON200 == nil {
		err = unexpected(res.HTTPResponse, res.Body)
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to archive access provider", err.Error())
	}
}

func (r *AccessProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func providerFromAPI(p *governance.AccessProvider) accessProviderModel {
	return accessProviderModel{ID: types.StringValue(p.Id), Type: p.Type, With: p.With}
}
