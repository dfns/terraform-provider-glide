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

func TestAccAccessRule(t *testing.T) {
	gov := newFakeGovernance(t)
	sameRule := statecheck.CompareValue(compare.ValuesSame())
	recreated := statecheck.CompareValue(compare.ValuesDiffer())
	rule := tfjsonpath.New("id")
	jumpRole := gov.rule(`
		name                 = "Prod read-only"
		description          = ""
		max_duration_seconds = 7200
		requester_groups     = ["grp_engineers"]
		target_provider_id   = "aws-iam-jump"
		target = {
		  targetRoleArn = { values = ["arn:aws:iam::111111111111:role/tfa-prod"] }
		}
	`)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: protoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			return gov.allArchived()
		},
		Steps: []resource.TestStep{
			{
				Config: gov.rule(`
					name                 = "Prod admin"
					description          = ""
					max_duration_seconds = 3600
					requester_groups     = ["grp_engineers"]
					target_provider_id   = "aws-sso" # the type of aws-sso-v2, not its ID
					target = {
					  accountId        = { values = ["111111111111"] }
					  permissionSetArn = { values = ["arn:aws:sso:::permissionSet/ssoins-1/ps-1"] }
					}
				`),
				ExpectError: regexp.MustCompile(`(?s)Unable to create access rule.*governance API answered 404 Not Found: provider not found`),
			},
			{
				Config: gov.rule(`
					name                 = "Prod admin"
					description          = ""
					max_duration_seconds = 3600
					requester_groups     = ["grp_engineers"]
					target_provider_id   = "aws-sso-v2"
					target = {
					  accountId = { values = ["111111111111"] }
					}
				`),
				ExpectError: regexp.MustCompile(`(?s)Unable to create access rule.*400 Bad Request: target is missing required\s+arguments\s+from\s+the\s+provider\s+schema`),
			},
			{
				Config: gov.rule(`
					name                 = "Prod admin"
					description          = "Admin access to prod"
					max_duration_seconds = 3600
					requester_groups     = ["grp_engineers"]
					approver_users       = ["usr_reviewer"]
					target_provider_id = "aws-sso-v2"
					target = {
					  permissionSetArn = { values = ["arn:aws:sso:::permissionSet/ssoins-1/ps-1"] }
					  accountId = {
					    values = ["222222222222", "111111111111"]
					    groupings = { organizationalUnit = ["ou-prod-1"] }
					  }
					}
				`),
				ConfigStateChecks: []statecheck.StateCheck{
					sameRule.AddStateValue("glide_access_rule.test", rule),
					statecheck.ExpectKnownValue("glide_access_rule.test", tfjsonpath.New("approver_groups"), knownvalue.SetExact(nil)),
					statecheck.ExpectKnownValue("glide_access_rule.test", tfjsonpath.New("target").AtMapKey("permissionSetArn").AtMapKey("groupings"), knownvalue.MapExact(nil)),
				},
			},
			{
				ResourceName:      "glide_access_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: gov.rule(`
					name                 = "Prod read-only"
					description          = ""
					max_duration_seconds = 7200
					requester_groups     = ["grp_engineers", "grp_oncall"]
					approver_groups    = ["grp_leads"]
					approver_users     = []
					target_provider_id = "aws-sso-v2"
					target = {
					  permissionSetArn = { values = ["arn:aws:sso:::permissionSet/ssoins-1/ps-2"] }
					  accountId        = { values = ["111111111111"] }
					}
				`),
				ConfigStateChecks: []statecheck.StateCheck{
					sameRule.AddStateValue("glide_access_rule.test", rule),
					recreated.AddStateValue("glide_access_rule.test", rule),
					statecheck.ExpectKnownValue("glide_access_rule.test", tfjsonpath.New("name"), knownvalue.StringExact("Prod read-only")),
					statecheck.ExpectKnownValue("glide_access_rule.test", tfjsonpath.New("target").AtMapKey("accountId").AtMapKey("groupings"), knownvalue.MapExact(nil)),
				},
			},
			{
				// A rule archived outside Terraform is gone, so the next apply creates it again.
				PreConfig: func() { gov.archiveAll() },
				Config:    jumpRole,
				ConfigStateChecks: []statecheck.StateCheck{
					recreated.AddStateValue("glide_access_rule.test", rule),
					statecheck.ExpectKnownValue("glide_access_rule.test", tfjsonpath.New("approver_users"), knownvalue.SetExact(nil)),
				},
			},
			{
				PreConfig: func() {
					gov.failNext("GET /prod/gov/v1/access-rules/{ruleId}", http.StatusNotFound, governance.ErrorResponse{Error: "item query returned no items"})
				},
				RefreshState: true,
				ExpectError:  regexp.MustCompile(`(?s)Unable to read access rule.*governance API answered 404 Not Found`),
			},
			{
				Config: gov.rule(`
					name                 = "Prod read-only"
					description          = ""
					max_duration_seconds = 7200
					requester_groups     = ["grp_engineers"]
					target_provider_id   = "aws-sso-v2"
					target = {
					  accountId = { groupings = { organizationalUnit = [] } }
					}
				`),
				ExpectError: regexp.MustCompile(`(?s)groupings\["organizationalUnit"\] set must\s+contain at least 1 elements`),
			},
			{
				PreConfig: func() {
					gov.failNext("PUT /prod/gov/v1/access-rules/{ruleId}", http.StatusConflict, governance.ErrorResponse{Error: "the access rule has changed since it was loaded, reload it and try again"})
				},
				Config: gov.rule(`
					name                 = "Prod read-only"
					description          = ""
					max_duration_seconds = 1800
					requester_groups     = ["grp_engineers"]
					target_provider_id   = "aws-iam-jump"
					target = {
					  targetRoleArn = { values = ["arn:aws:iam::111111111111:role/tfa-prod"] }
					}
				`),
				ExpectError: regexp.MustCompile(`(?s)Unable to update access rule.*governance API answered 409 Conflict`),
			},
			{
				PreConfig: func() {
					// API Gateway answers before Glide when the credentials expired during the apply.
					gov.failNext("POST /prod/gov/v1/access-rules/{ruleId}/archive", http.StatusForbidden, map[string]string{"message": "The security token included in the request is expired"})
				},
				Config:      jumpRole,
				Destroy:     true,
				ExpectError: regexp.MustCompile(`(?s)Unable to archive access rule.*governance API answered 403 Forbidden:\s+{"message":"The security token\s+included in the request is expired"}`),
			},
		},
	})
}
