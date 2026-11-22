package provider

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/dfns/terraform-provider-glide/internal/governance"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

var protoV6ProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"glide": providerserver.NewProtocol6WithError(New("test")()),
}

// fakeGovernance stands in for glide's governance API with the behaviour the provider relies on: a rule keeps its ID
// across versions and targets an active provider with the arguments its type declares, archiving is final, and a
// provider cannot be archived while an active rule targets it. Operations the provider does not call are left
// unimplemented.
type fakeGovernance struct {
	governance.ServerInterface
	url string

	mu        sync.Mutex
	rules     map[string]*governance.AccessRuleDetail
	providers map[string]*governance.AccessProvider
	faults    map[string]func(http.ResponseWriter)
}

// seededProviders are the providers glide seeded from its deployment configuration, by ID. Terraform did not create
// them, so they outlive every test.
var seededProviders = map[string]string{"aws-sso-v2": "aws-sso", "aws-iam-jump": "aws-iam-jump"}

// targetArguments are the arguments a rule must set for each provider type, with the groupings each accepts, as
// glide's provider types declare them.
var targetArguments = map[string]map[string][]string{
	"aws-sso":      {"accountId": {"organizationalUnit"}, "permissionSetArn": nil},
	"aws-iam-jump": {"targetRoleArn": nil},
	"aws-idc-app":  {"applicationArn": nil},
}

func newFakeGovernance(t *testing.T) *fakeGovernance {
	// resource.Test skips without TF_ACC too, but only after the fake has started its server.
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skipf("set %s to run acceptance tests", resource.EnvTfAcc)
	}
	f := &fakeGovernance{
		rules:     map[string]*governance.AccessRuleDetail{},
		providers: map[string]*governance.AccessProvider{},
		faults:    map[string]func(http.ResponseWriter){},
	}
	for id, typ := range seededProviders {
		f.providers[id] = &governance.AccessProvider{Id: id, Type: typ, With: map[string]string{}, Status: governance.AccessProviderStatusACTIVE}
	}
	srv := httptest.NewServer(governance.HandlerWithOptions(f, governance.StdHTTPServerOptions{
		BaseURL:     "/prod",
		Middlewares: []governance.MiddlewareFunc{f.injectFaults, requireSigV4},
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL + "/prod/"
	// The provider signs with whatever credentials the AWS SDK finds, so keep them static and away from the
	// developer's own profile.
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_PROFILE", "")
	return f
}

// requireSigV4 checks signatures the way API Gateway's AWS_IAM authorization does, against the test's credentials.
func requireSigV4(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		hash := sha256.Sum256(body)
		date, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		// Re-sign only the headers the client signed, since its transport adds others such as Accept-Encoding.
		want := httptest.NewRequest(r.Method, r.URL.String(), nil)
		want.Host = r.Host
		want.ContentLength = r.ContentLength
		_, signed, _ := strings.Cut(r.Header.Get("Authorization"), "SignedHeaders=")
		signed, _, _ = strings.Cut(signed, ",")
		for h := range strings.SplitSeq(signed, ";") {
			want.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
		}
		creds := aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}
		err := v4.NewSigner().SignHTTP(r.Context(), creds, want, hex.EncodeToString(hash[:]), "execute-api", "eu-west-3", date)
		if err != nil || want.Header.Get("Authorization") != r.Header.Get("Authorization") {
			writeJSON(w, http.StatusForbidden, map[string]string{"message": "The request signature we calculated does not match the signature you provided."})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// failNext makes the next request to pattern, as registered by the generated handler, answer status with body.
func (f *fakeGovernance) failNext(pattern string, status int, body any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults[pattern] = func(w http.ResponseWriter) { writeJSON(w, status, body) }
}

func (f *fakeGovernance) injectFaults(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		fail, ok := f.faults[r.Pattern]
		delete(f.faults, r.Pattern)
		f.mu.Unlock()
		if ok {
			fail(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (f *fakeGovernance) config(resources string) string {
	return fmt.Sprintf(`
		provider "glide" {
		  governance_api_url = %q
		  aws_region         = "eu-west-3"
		}

		%s
	`, f.url, resources)
}

func (f *fakeGovernance) rule(body string) string {
	return f.config(`resource "glide_access_rule" "test" {` + body + `}`)
}

func (f *fakeGovernance) archiveAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rules {
		r.Status = governance.AccessRuleStatusARCHIVED
	}
	for id, p := range f.providers {
		if _, seeded := seededProviders[id]; !seeded {
			p.Status = governance.AccessProviderStatusARCHIVED
		}
	}
}

func (f *fakeGovernance) allArchived() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, r := range f.rules {
		if r.Status != governance.AccessRuleStatusARCHIVED {
			return fmt.Errorf("access rule %s is %s", id, r.Status)
		}
	}
	for id, p := range f.providers {
		if _, seeded := seededProviders[id]; !seeded && p.Status != governance.AccessProviderStatusARCHIVED {
			return fmt.Errorf("access provider %s is %s", id, p.Status)
		}
	}
	return nil
}

func (f *fakeGovernance) GovCreateAccessRule(w http.ResponseWriter, r *http.Request) {
	var body governance.CreateAccessRuleRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, governance.ErrorResponse{Error: err.Error()})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if status, refusal := f.checkTarget(body.Target); refusal != "" {
		writeJSON(w, status, governance.ErrorResponse{Error: refusal})
		return
	}
	rule := &governance.AccessRuleDetail{ID: fmt.Sprintf("rul_%d", len(f.rules)+1), Status: governance.AccessRuleStatusACTIVE, IsCurrent: true}
	setRule(rule, body)
	f.rules[rule.ID] = rule
	writeJSON(w, http.StatusCreated, rule)
}

func (f *fakeGovernance) GovGetAccessRule(w http.ResponseWriter, r *http.Request, ruleID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, ok := f.rules[ruleID]
	if !ok {
		writeJSON(w, http.StatusNotFound, governance.ErrorResponse{Error: "item query returned no items"})
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (f *fakeGovernance) GovUpdateAccessRule(w http.ResponseWriter, r *http.Request, ruleID string) {
	var body governance.CreateAccessRuleRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, governance.ErrorResponse{Error: err.Error()})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, ok := f.rules[ruleID]
	if !ok {
		writeJSON(w, http.StatusNotFound, governance.ErrorResponse{Error: "this rule doesn't exist"})
		return
	}
	if status, refusal := f.checkTarget(body.Target); refusal != "" {
		writeJSON(w, status, governance.ErrorResponse{Error: refusal})
		return
	}
	setRule(rule, body)
	writeJSON(w, http.StatusOK, rule)
}

func (f *fakeGovernance) GovArchiveAccessRule(w http.ResponseWriter, r *http.Request, ruleID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, ok := f.rules[ruleID]
	if !ok {
		writeJSON(w, http.StatusNotFound, governance.ErrorResponse{Error: "this rule doesn't exist"})
		return
	}
	rule.Status = governance.AccessRuleStatusARCHIVED
	writeJSON(w, http.StatusOK, rule)
}

// checkTarget refuses a rule target the way glide's ProcessTarget does, without checking values against the options
// glide caches from the provider.
func (f *fakeGovernance) checkTarget(target governance.CreateAccessRuleTarget) (int, string) {
	p, ok := f.providers[target.ProviderId]
	if !ok || p.Status != governance.AccessProviderStatusACTIVE {
		return http.StatusNotFound, "provider not found"
	}
	arguments := targetArguments[p.Type]
	if len(arguments) != len(target.With) {
		return http.StatusBadRequest, "target is missing required arguments from the provider schema"
	}
	for id, arg := range target.With {
		groupings, ok := arguments[id]
		if !ok {
			return http.StatusBadRequest, "argument does not match schema for provider"
		}
		chosen := len(arg.Values) != 0
		for grouping, options := range arg.Groupings {
			if !slices.Contains(groupings, grouping) {
				return http.StatusBadRequest, "argument group does not match schema for provider"
			}
			chosen = chosen || len(options) != 0
		}
		if !chosen {
			return http.StatusBadRequest, "arguments must have at least 1 value or group value"
		}
	}
	return 0, ""
}

// setRule makes body the next version of rule, the way glide stores it: approvers it omits are empty.
func setRule(rule *governance.AccessRuleDetail, body governance.CreateAccessRuleRequestBody) {
	rule.Name = body.Name
	rule.Description = body.Description
	rule.Groups = body.Groups
	rule.TimeConstraints = body.TimeConstraints
	rule.Approval = governance.ApproverConfig{Groups: &[]string{}, Users: &[]string{}}
	if body.Approval.Groups != nil {
		rule.Approval.Groups = body.Approval.Groups
	}
	if body.Approval.Users != nil {
		rule.Approval.Users = body.Approval.Users
	}
	rule.Target = governance.AccessRuleTargetDetail{
		Provider: governance.Provider{Id: body.Target.ProviderId},
		With:     map[string]governance.AccessRuleTargetDetailArguments{},
	}
	for field, arg := range body.Target.With {
		rule.Target.With[field] = governance.AccessRuleTargetDetailArguments{Values: arg.Values, Groupings: arg.Groupings}
	}
}

func (f *fakeGovernance) GovCreateProvider(w http.ResponseWriter, r *http.Request) {
	var body governance.GovCreateProviderJSONRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, governance.ErrorResponse{Error: err.Error()})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := &governance.AccessProvider{
		Id:     fmt.Sprintf("prv_%d", len(f.providers)+1),
		Type:   body.Type,
		With:   body.With,
		Status: governance.AccessProviderStatusACTIVE,
	}
	f.providers[p.Id] = p
	writeJSON(w, http.StatusCreated, p)
}

func (f *fakeGovernance) GovGetProvider(w http.ResponseWriter, r *http.Request, providerID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.providers[providerID]
	if !ok {
		writeJSON(w, http.StatusNotFound, governance.ErrorResponse{Error: "access provider not found"})
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (f *fakeGovernance) GovUpdateProvider(w http.ResponseWriter, r *http.Request, providerID string) {
	var body governance.GovUpdateProviderJSONRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, governance.ErrorResponse{Error: err.Error()})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.providers[providerID]
	switch {
	case !ok:
		writeJSON(w, http.StatusNotFound, governance.ErrorResponse{Error: "access provider not found"})
	case p.Status == governance.AccessProviderStatusARCHIVED:
		writeJSON(w, http.StatusConflict, governance.ErrorResponse{Error: "the access provider is archived"})
	default:
		p.With = body.With
		writeJSON(w, http.StatusOK, p)
	}
}

func (f *fakeGovernance) GovArchiveProvider(w http.ResponseWriter, r *http.Request, providerID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.providers[providerID]
	if !ok {
		writeJSON(w, http.StatusNotFound, governance.ErrorResponse{Error: "access provider not found"})
		return
	}
	for _, rule := range f.rules {
		if rule.Status == governance.AccessRuleStatusACTIVE && rule.Target.Provider.Id == providerID {
			writeJSON(w, http.StatusConflict, governance.ErrorResponse{Error: fmt.Sprintf("access rule %s targets the provider", rule.ID)})
			return
		}
	}
	p.Status = governance.AccessProviderStatusARCHIVED
	writeJSON(w, http.StatusOK, p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
