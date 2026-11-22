package provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/dfns/terraform-provider-glide/internal/governance"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = &GlideProvider{}

type GlideProvider struct {
	version string
}

type glideProviderModel struct {
	GovernanceAPIURL types.String `tfsdk:"governance_api_url"`
	AWSRegion        types.String `tfsdk:"aws_region"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &GlideProvider{version: version}
	}
}

func (p *GlideProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "glide"
	resp.Version = p.version
}

func (p *GlideProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages access providers and rules in Glide, Dfns Privileged Access Management, through its governance API.",
		Attributes: map[string]schema.Attribute{
			"governance_api_url": schema.StringAttribute{
				MarkdownDescription: "URL of the Glide governance API, including the API Gateway stage, such as `https://abc123.execute-api.eu-west-3.amazonaws.com/prod/`.",
				Required:            true,
			},
			"aws_region": schema.StringAttribute{
				MarkdownDescription: "AWS region of the governance API, used to sign requests with SigV4.",
				Required:            true,
			},
		},
	}
}

func (p *GlideProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config glideProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if config.GovernanceAPIURL.IsUnknown() || config.AWSRegion.IsUnknown() {
		resp.Diagnostics.AddError("Unknown provider configuration", "governance_api_url and aws_region must be known before planning.")
		return
	}

	region := config.AWSRegion.ValueString()
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		resp.Diagnostics.AddError("Unable to load AWS configuration", err.Error())
		return
	}
	client, err := governance.NewClientWithResponses(
		config.GovernanceAPIURL.ValueString(),
		// Without a deadline, a connection that stalls would hang plan and apply until they are cancelled.
		governance.WithHTTPClient(&http.Client{Timeout: time.Minute}),
		governance.WithRequestEditorFn(signRequest(awsCfg.Credentials, region)),
	)
	if err != nil {
		resp.Diagnostics.AddError("Unable to create the governance API client", err.Error())
		return
	}
	resp.ResourceData = client
}

func (p *GlideProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewAccessProviderResource,
		NewAccessRuleResource,
	}
}

func (p *GlideProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return nil
}

// signRequest signs requests with SigV4 for the governance API Gateway, which uses AWS_IAM authorization. It retrieves
// credentials on every request so that applies outlive the credentials they started with.
func signRequest(credentials aws.CredentialsProvider, region string) governance.RequestEditorFn {
	signer := v4.NewSigner()
	return func(ctx context.Context, req *http.Request) error {
		creds, err := credentials.Retrieve(ctx)
		if err != nil {
			return err
		}
		var body []byte
		if req.Body != nil {
			body, err = io.ReadAll(req.Body)
			if err != nil {
				return err
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		hash := sha256.Sum256(body)
		return signer.SignHTTP(ctx, creds, req, hex.EncodeToString(hash[:]), "execute-api", region, time.Now())
	}
}

// governanceResource gives a resource the governance API client the provider configures.
type governanceResource struct {
	client *governance.ClientWithResponses
}

func (r *governanceResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*governance.ClientWithResponses)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("Expected *governance.ClientWithResponses, got %T.", req.ProviderData))
		return
	}
	r.client = client
}

// unexpected describes an answer that does not carry the payload the call expects, such as an error status. It adds the
// validations that refused a provider configuration, which Glide's error message does not name, and keeps the raw body
// of answers that are not Glide's, such as API Gateway's.
func unexpected(res *http.Response, body []byte) error {
	var glide governance.ValidationErrorResponse
	if json.Unmarshal(body, &glide) != nil || glide.Error == "" {
		return fmt.Errorf("governance API answered %s: %s", res.Status, strings.TrimSpace(string(body)))
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "governance API answered %s: %s", res.Status, glide.Error)
	if glide.Validations != nil {
		for _, v := range *glide.Validations {
			fmt.Fprintf(&msg, "\n%s:", v.Name)
			for _, log := range v.Logs {
				fmt.Fprintf(&msg, "\n  %s %s", log.Level, log.Msg)
			}
		}
	}
	return errors.New(msg.String())
}
