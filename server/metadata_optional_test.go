package server_test

// The metadata checks can be switched off, so that someone running Sentinel alone can send just a query.

import (
	"context"
	"strings"
	"testing"

	sentinelv1 "github.com/zafrem/bastion-sentinel/proto"
)

const checksOff = "metadata_validation: { enabled: false }\n"

func queryOnly(query string) map[string]any { return map[string]any{"query": query} }

func TestMetadataChecksOff_RESTAcceptsAQueryAlone(t *testing.T) {
	srv, _ := restFrom(t, checksOff)
	for name, c := range map[string]struct {
		query, want string
	}{
		"harmless query":  {benign, "PASSED"},
		"injection":       {attack, "BLOCKED"},
		"over-long query": {strings.Repeat("quarterly figures. ", 600), "BLOCKED"},
	} {
		if r := post(t, srv, "/v1/sentinel/validate/input", queryOnly(c.query)); r["status"] != c.want {
			t.Errorf("%s: status %v, want %s", name, r["status"], c.want)
		}
	}
	body := queryOnly(benign)
	body["retrieved_documents"] = []string{"Revenue rose."}
	if r := post(t, srv, "/v1/sentinel/validate/input/contextual", body); r["status"] != "PASSED" {
		t.Errorf("contextual: status %v, want PASSED", r["status"])
	}
}

func TestMetadataChecksOff_GRPCAcceptsAQueryAlone(t *testing.T) {
	g := grpcFrom(t, checksOff)
	r, err := g.Validate(context.Background(), &sentinelv1.ValidateRequest{Query: benign})
	if err != nil || r.GetStatus() != sentinelv1.ValidateResponse_PASSED {
		t.Errorf("err=%v status=%v, want PASSED", err, r.GetStatus())
	}
}

// Leaving the setting out, or changing something else in the section, keeps the checks on.
func TestMetadataChecks_OnByDefault(t *testing.T) {
	for name, doc := range map[string]string{
		"no section":              "version: '3.0'\n",
		"section without enabled": "metadata_validation: { business_rules: [] }\n",
	} {
		srv, _ := restFrom(t, doc)
		if r := post(t, srv, "/v1/sentinel/validate/input", queryOnly(benign)); r["status"] != "BLOCKED" {
			t.Errorf("%s: status %v, want BLOCKED", name, r["status"])
		}
	}
}

func TestMetadataChecks_CanBeSetPerProfile(t *testing.T) {
	srv, _ := restFrom(t, `
policy:
  tenants: { me: personal }
  profiles:
    personal: { metadata_validation: { enabled: false } }
`)
	mine := map[string]any{"query": benign, "metadata": map[string]string{"tenant_id": "me"}}
	if r := post(t, srv, "/v1/sentinel/validate/input", mine); r["status"] != "PASSED" {
		t.Errorf("personal profile: status %v, want PASSED", r["status"])
	}
	other := map[string]any{"query": benign, "metadata": map[string]string{"tenant_id": "acme"}}
	if r := post(t, srv, "/v1/sentinel/validate/input", other); r["status"] != "BLOCKED" {
		t.Errorf("base configuration: status %v, want BLOCKED", r["status"])
	}
}
