package provider

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/dfns/terraform-provider-glide/internal/governance"
	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

func TestAccAccessProvider(t *testing.T) {
	gov := newFakeGovernance(t)
	sameProvider := statecheck.CompareValue(compare.ValuesSame())
	replaced := statecheck.CompareValue(compare.ValuesDiffer())
	id := tfjsonpath.New("id")
	jump := `
		resource "glide_access_provider" "test" {
		  type = "aws-iam-jump"
		  with = {
		    roleArn      = "arn:aws:iam::111111111111:role/manager"
		    jumpRoleArn  = "arn:aws:iam::111111111111:role/jump"
		    principalArn = "arn:aws:iam::222222222222:role/runner"
		  }
		}
	`
	rule := `
		resource "glide_access_rule" "test" {
		  name                 = "Prod"
		  description          = ""
		  max_duration_seconds = 3600
		  requester_groups     = ["grp_engineers"]
		  target_provider_id   = glide_access_provider.test.id
		  target = {
		    targetRoleArn = { values = ["arn:aws:iam::111111111111:role/tfa-prod"] }
		  }
		}
	`
	targetsProvider := statecheck.CompareValuePairs(
		"glide_access_rule.test", tfjsonpath.New("target_provider_id"), "glide_access_provider.test", id, compare.ValuesSame(),
	)
	sso := func(lifecycle string) string {
		return `
			resource "glide_access_provider" "test" {
			  type = "aws-sso"
			  with = {
			    ssoRoleArn      = "arn:aws:iam::111111111111:role/sso"
			    instanceArn     = "arn:aws:sso:::instance/ssoins-1"
			    identityStoreId = "d-1"
			  }
			  ` + lifecycle + `
			}

			resource "glide_access_rule" "test" {
			  name                 = "Prod"
			  description          = ""
			  max_duration_seconds = 3600
			  requester_groups     = ["grp_engineers"]
			  target_provider_id   = glide_access_provider.test.id
			  target = {
			    accountId        = { values = ["111111111111"] }
			    permissionSetArn = { values = ["arn:aws:sso:::permissionSet/ssoins-1/ps-1"] }
			  }
			}
		`
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: protoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			return gov.allArchived()
		},
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					gov.failNext("POST /prod/gov/v1/providers", http.StatusBadRequest, governance.ValidationErrorResponse{
						Error: "the provider configuration failed validation",
						Validations: &[]governance.ProviderConfigValidation{{
							Id:              "assume-role",
							Name:            "Assume the management role",
							Status:          governance.ProviderConfigValidationStatusERROR,
							FieldsValidated: []string{"roleArn"},
							Logs:            []governance.Log{{Level: governance.LogLevelERROR, Msg: "AccessDenied"}},
						}},
					})
				},
				Config:      gov.config(jump),
				ExpectError: regexp.MustCompile(`(?s)Unable to create access provider.*400 Bad Request: the provider configuration failed\s+validation\s+Assume the management role:\s+ERROR AccessDenied`),
			},
			{
				Config: gov.config(jump + rule),
				ConfigStateChecks: []statecheck.StateCheck{
					replaced.AddStateValue("glide_access_provider.test", id),
					targetsProvider,
				},
			},
			{
				ResourceName:      "glide_access_provider.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				// A provider archived outside Terraform is gone, so the next apply creates it again.
				PreConfig: func() { gov.archiveAll() },
				Config:    gov.config(jump + rule),
				ConfigStateChecks: []statecheck.StateCheck{
					sameProvider.AddStateValue("glide_access_provider.test", id),
					replaced.AddStateValue("glide_access_provider.test", id),
					targetsProvider,
				},
			},
			{
				Config: gov.config(`
					resource "glide_access_provider" "test" {
					  type = "aws-iam-jump"
					  with = {
					    roleArn      = "arn:aws:iam::111111111111:role/manager"
					    jumpRoleArn  = "arn:aws:iam::111111111111:role/jump"
					    principalArn = "arn:aws:iam::333333333333:role/runner"
					    region       = "eu-west-3"
					  }
					}
				` + rule),
				ConfigStateChecks: []statecheck.StateCheck{
					sameProvider.AddStateValue("glide_access_provider.test", id),
					statecheck.ExpectKnownValue("glide_access_provider.test", tfjsonpath.New("with").AtMapKey("region"), knownvalue.StringExact("eu-west-3")),
				},
			},
			{
				// Replacing destroys first by default, while the rule still targets the provider.
				Config:      gov.config(sso("")),
				ExpectError: regexp.MustCompile(`(?s)Unable to archive access provider.*governance API answered 409 Conflict`),
			},
			{
				Config: gov.config(sso("lifecycle { create_before_destroy = true }")),
				ConfigStateChecks: []statecheck.StateCheck{
					replaced.AddStateValue("glide_access_provider.test", id),
					targetsProvider,
				},
			},
		},
	})
}
