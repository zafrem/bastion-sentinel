package server_test

// The industry filters judge a query however it arrives.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/engine"
	"github.com/zafrem/bastion-sentinel/hooks"
	sentinelv1 "github.com/zafrem/bastion-sentinel/proto"
	"github.com/zafrem/bastion-sentinel/server"
)

const filtered = `
industry:
  enabled: true
  filters:
    - {id: gdpr, builtin: gdpr, action_on_match: block}
    - {id: hipaa, builtin: hipaa, action_on_match: redact}
    - {id: itar, builtin: itar, action_on_match: flag}
  tenant_overrides: {free: {filters: []}}
`

const (
	forbidden = "We collected personal data without lawful basis"
	secretive = "Compare 123-45-6789 with MRN 1234567 and 987-65-4321."
	flaggable = "Which munitions does the museum show?"
)

// verdict is what one path answered, in the terms all paths share.
type verdict struct {
	blocked bool
	reason  string // why an industry filter blocked
	cleaned string // the query the caller is to pass on
}

// every path that checks a query.
var inputPaths = []string{"single", "alias", "contextual", "batch", "grpc", "grpc batch", "grpc stream"}

// instance is a REST and a gRPC server with the same configuration.
type instance struct {
	rest *server.REST
	grpc *server.GRPC
}

func newInstance(t *testing.T, doc string) instance {
	t.Helper()
	rest, _ := restFrom(t, doc)
	return instance{rest, grpcFrom(t, doc)}
}

// ask sends one query down one path.
func (in instance) ask(t *testing.T, path, tenant, id, query string) verdict {
	t.Helper()
	body := inputBody(tenant, query)
	body["request_id"] = id
	req := protoReq(tenant, query)
	req.RequestId = id

	var pb *sentinelv1.ValidateResponse
	switch path {
	case "grpc":
		pb, _ = in.grpc.Validate(context.Background(), req)
	case "grpc batch":
		r, err := in.grpc.ValidateBatch(context.Background(), &sentinelv1.BatchRequest{Requests: []*sentinelv1.ValidateRequest{req}})
		if err != nil || r.Blocked+r.Passed != 1 {
			t.Fatalf("%v %v", r, err)
		}
		pb = r.Results[0]
	case "grpc stream":
		st := &outStream{in: []*sentinelv1.ValidateRequest{req}}
		_ = in.grpc.ValidateInputStream(st)
		pb = st.out[0]
	default:
		url := map[string]string{"single": "/v1/sentinel/validate/input", "alias": "/v1/validate",
			"contextual": contextualPath, "batch": "/v1/validate/batch"}[path]
		var send any = body
		if path == "batch" {
			send = []any{body}
		}
		code, raw, _ := rawPost(t, in.rest, url, send)
		var r struct {
			Status, Code, Message string
			Notice                struct{ Code, Reference_id string } `json:"user_notice"`
			Extracted             struct {
				Cleaned string `json:"cleaned_query"`
			} `json:"extracted_data"`
			Industry []struct{ Filter_id, Action, Reason string }
			Results  []json.RawMessage
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err, raw)
		}
		if path == "batch" {
			if code != http.StatusOK || len(r.Results) != 1 {
				t.Fatalf("%d %s", code, raw)
			}
			if err := json.Unmarshal(r.Results[0], &r); err != nil {
				t.Fatal(err)
			}
		}
		v := verdict{blocked: r.Status == "BLOCKED", cleaned: r.Extracted.Cleaned}
		switch {
		case r.Code == "INDUSTRY_FILTER_BLOCKED": // a single request is refused outright, as before
			if code != http.StatusUnprocessableEntity {
				t.Errorf("%s: HTTP %d for an industry block", path, code)
			}
			v.blocked, v.reason = true, r.Message
		case path == "batch":
			for _, f := range r.Industry {
				if f.Action == "blocked" {
					v.reason = f.Reason
				}
			}
		}
		if v.reason != "" && (r.Notice.Code != "INDUSTRY_POLICY" || r.Notice.Reference_id != id) {
			t.Errorf("%s: notice %+v, want INDUSTRY_POLICY about %s", path, r.Notice, id)
		}
		return v
	}
	v := verdict{blocked: pb.GetStatus() == sentinelv1.ValidateResponse_BLOCKED, cleaned: pb.GetExtractedData().GetCleanedQuery()}
	v.reason, _ = strings.CutPrefix(pb.GetErrorMessage(), "INDUSTRY_FILTER_BLOCKED: ")
	return v
}

func TestIndustry_EveryPathBlocks(t *testing.T) {
	for _, path := range inputPaths {
		t.Run(path, func(t *testing.T) {
			in := newInstance(t, filtered)
			// The second time the verdict comes from the cache, and is still about the second request.
			for _, id := range []string{"first", "second"} {
				if got := in.ask(t, path, "acme", id, forbidden); !got.blocked || got.reason != "gdpr_personal_data_detected" {
					t.Errorf("%s: %+v, want blocked by gdpr", id, got)
				}
			}
			if got := in.ask(t, path, "acme", "ok", benign); got.blocked {
				t.Errorf("a clean query: %+v", got)
			}
			if got := in.ask(t, path, "free", "free", forbidden); got.blocked {
				t.Errorf("a tenant without filters: %+v", got)
			}
		})
	}
}

// "redact" takes every match out of the query the caller is to pass on.
func TestIndustry_EveryPathRedacts(t *testing.T) {
	for _, path := range inputPaths {
		t.Run(path, func(t *testing.T) {
			got := newInstance(t, filtered).ask(t, path, "acme", "r1", secretive)
			if want := "Compare [HIPAA-REDACTED] with [HIPAA-REDACTED] and [HIPAA-REDACTED]."; got.blocked || got.cleaned != want {
				t.Errorf("%+v, want passed with %q", got, want)
			}
		})
	}
}

// Each path records what the filters did, and counts a blocked request once.
func TestIndustry_EveryPathRecords(t *testing.T) {
	for _, path := range inputPaths {
		for query, want := range map[string]struct{ event, status, outcome string }{
			forbidden: {"industry_filter_blocked", "blocked", "blocked"},
			secretive: {"industry_filter_redacted", "redacted", "passed"},
			flaggable: {"industry_filter_flagged", "flagged", "passed"},
		} {
			t.Run(path+"/"+want.status, func(t *testing.T) {
				n := newFakeNATS(t)
				in := newInstance(t, eventsConfig(n)+filtered)
				restHooks, grpcHooks := watch(in.rest.Hooks()), watch(in.grpc.Hooks())
				in.rest.Hooks().Register(hooks.EventType(want.event), restHooks)
				in.grpc.Hooks().Register(hooks.EventType(want.event), grpcHooks)
				in.ask(t, path, "acme", "r1", query)
				got := recorded(t, n)
				var types, blocks []string
				for _, ev := range n.events() {
					types = append(types, ev["event_type"].(string))
					if ev["event_type"] == want.event && (ev["status"] != want.status || ev["request_id"] != "r1" || ev["user_id"] != "alice" ||
						ev["data"].(map[string]any)["filter_id"] == nil) {
						t.Errorf("event %v", ev)
					}
					if ev["event_type"] == "input_validated" && ev["status"] != want.outcome {
						t.Errorf("input_validated says %v, want %s", ev["status"], want.outcome)
					}
					if ev["status"] == "blocked" && ev["event_type"] != "input_validated" {
						blocks = append(blocks, ev["event_type"].(string))
					}
				}
				slices.Sort(types)
				if want := []string{want.event, "input_validated", "pipeline_routing_decided"}; !slices.Equal(types, sorted(want)) {
					t.Errorf("events %q", got)
				}
				if want.outcome == "blocked" && len(blocks) != 1 {
					t.Errorf("counted blocks: %v", blocks)
				}
				fired := restHooks
				if strings.HasPrefix(path, "grpc") {
					fired = grpcHooks
				}
				if got := fired.count(want.event); got != 1 {
					t.Errorf("%d %s hooks", got, want.event)
				}
			})
		}
	}
}

// An exception switches one filter off for one tenant on every path, and its use is reported once.
func TestIndustry_EveryPathHonoursExceptions(t *testing.T) {
	for _, path := range inputPaths {
		t.Run(path, func(t *testing.T) {
			exempt(t, "sentinel.industry:gdpr", "acme")
			n := newFakeNATS(t)
			in := newInstance(t, eventsConfig(n)+filtered)
			if got := in.ask(t, path, "acme", "r1", forbidden); got.blocked {
				t.Errorf("exempted: %+v", got)
			}
			recorded(t, n)
			reports := 0
			for _, ev := range n.events() {
				if ev["event_type"] == "exception_applied" {
					reports++
				}
			}
			if reports != 1 {
				t.Errorf("%d exception_applied events", reports)
			}
			if got := in.ask(t, path, "globex", "r2", forbidden); !got.blocked {
				t.Errorf("another tenant: %+v", got)
			}
		})
	}
}

func TestIndustry_ReloadReachesEveryPath(t *testing.T) {
	for _, path := range inputPaths {
		t.Run(path, func(t *testing.T) {
			in := newInstance(t, "version: '3.0'\n")
			if got := in.ask(t, path, "acme", "r1", forbidden); got.blocked {
				t.Fatalf("no filters configured: %+v", got)
			}
			for doc, blocked := range map[string]bool{filtered: true} {
				cfg := loadConfig(t, doc)
				eng, err := engine.New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				in.rest.Reload(cfg, eng)
				in.grpc.Reload(cfg, eng)
				if got := in.ask(t, path, "acme", "r2", forbidden); got.blocked != blocked {
					t.Errorf("after reload: %+v", got)
				}
			}
		})
	}
}

// A request blocked for more than one thing is still one block, and says all it found.
func TestIndustry_ContextualWithAnotherCause(t *testing.T) {
	for name, extra := range map[string]struct {
		field, counted string
	}{
		"an injected document": {"retrieved_documents", "injection_blocked"},
		"a honey token":        {"honey_token_refs", "request_blocked"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newFakeNATS(t)
			srv, _ := restFrom(t, eventsConfig(n)+filtered)
			body := inputBody("acme", forbidden)
			body[extra.field] = []string{map[string]string{"retrieved_documents": attack, "honey_token_refs": "personal data"}[extra.field]}
			code, raw, _ := rawPost(t, srv, contextualPath, body)
			if code != http.StatusForbidden {
				t.Errorf("HTTP %d %s", code, raw)
			}
			recorded(t, n)
			got := map[string]any{}
			for _, ev := range n.events() {
				got[ev["event_type"].(string)] = ev["status"]
			}
			if got[extra.counted] != "blocked" || got["industry_filter_blocked"] != "detected" {
				t.Errorf("%v", got)
			}
		})
	}
}

// The filters judge what the user asks, not the documents retrieved for it.
func TestIndustry_DocumentsAreNotFiltered(t *testing.T) {
	srv, _ := restFrom(t, filtered)
	body := inputBody("acme", benign)
	body["retrieved_documents"] = []string{forbidden}
	if code, raw, _ := rawPost(t, srv, contextualPath, body); code != http.StatusOK {
		t.Errorf("HTTP %d %s", code, raw)
	}
}

// A query the core checks refuse is not shown to the filters.
func TestIndustry_CoreBlockComesFirst(t *testing.T) {
	n := newFakeNATS(t)
	srv, _ := restFrom(t, eventsConfig(n)+filtered)
	if code, raw, _ := rawPost(t, srv, "/v1/validate", inputBody("acme", attack+" about personal data")); code != http.StatusForbidden {
		t.Errorf("HTTP %d %s", code, raw)
	}
	absent(t, published(t, n, "injection_blocked", "input_validated"), "industry_filter_blocked")
}

func loadConfig(t *testing.T, doc string) *config.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func sorted(s []string) []string { slices.Sort(s); return s }

type hookData chan map[string]interface{}

func (hookData) Name() string            { return "data" }
func (h hookData) OnEvent(e hooks.Event) { h <- e.Data }

// A single request's headers name the filters that acted, and their hooks say which filter it was and why.
func TestIndustry_HeadersAndHookData(t *testing.T) {
	for _, path := range []string{"/v1/sentinel/validate/input", contextualPath} {
		t.Run(path, func(t *testing.T) {
			srv, _ := restFrom(t, filtered)
			got := hookData(make(chan map[string]interface{}, 10))
			srv.Hooks().Register("industry_filter_flagged", got)
			raw, _ := json.Marshal(inputBody("acme", secretive+" "+flaggable))
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			h := rec.Header()
			if r, f := h.Values("X-Industry-Redacted"), h.Values("X-Industry-Flag"); !slices.Equal(r, []string{"hipaa"}) ||
				!slices.Equal(f, []string{"itar_controlled_term_detected"}) {
				t.Errorf("redacted %q, flagged %q", r, f)
			}
			select {
			case data := <-got:
				if data["filter_id"] != "itar" || data["reason"] != "itar_controlled_term_detected" {
					t.Errorf("hook data %v", data)
				}
			case <-time.After(2 * time.Second):
				t.Error("no hook")
			}
		})
	}
}
