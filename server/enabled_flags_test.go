package server_test

// prompt_injection.enabled, output_validation.enabled and metrics.enabled switch off what they name. Left out,
// they leave it on.

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/zafrem/bastion-sentinel/cache"
	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/engine"
	sentinelv1 "github.com/zafrem/bastion-sentinel/proto"
	"github.com/zafrem/bastion-sentinel/server"
)

const (
	injectionOff = "prompt_injection: { enabled: false }\nmetadata_validation: { enabled: false }\n"
	outputOff    = "output_validation: { enabled: false }\n"
	// An answer that the shipped output rules block (an API key) and redact (an e-mail address).
	leaky = "Use sk-abcdefghijklmnopqrstuvwxyz0123456789 and write to jane.doe@example.com."
)

func outputBody(tenant, response string) map[string]any {
	return map[string]any{"request_id": "o1", "llm_response": response,
		"user": map[string]any{"TenantID": tenant, "UserID": "alice", "AccessLevel": "full"}}
}

func promptCheck(t *testing.T, r map[string]any) map[string]any {
	t.Helper()
	checks, _ := r["checks"].(map[string]any)
	p, ok := checks["prompt_injection"].(map[string]any)
	if !ok {
		t.Fatalf("no prompt check in %v", r)
	}
	return p
}

func checkStatuses(t *testing.T, r map[string]any) []string {
	t.Helper()
	checks, ok := r["Checks"].(map[string]any)
	if !ok {
		t.Fatalf("no checks in %v", r)
	}
	var out []string
	for _, name := range []string{"PIICheck", "HallucinationCheck", "ContentCheck", "PermissionCheck", "FormatCheck"} {
		c, _ := checks[name].(map[string]any)
		s, _ := c["Status"].(string)
		out = append(out, s)
	}
	return out
}

func TestPromptInjectionOff_RESTLetsTheQueryThrough(t *testing.T) {
	srv, _ := restFrom(t, injectionOff)
	r := post(t, srv, "/v1/sentinel/validate/input", queryOnly(attack))
	p := promptCheck(t, r)
	if r["status"] != "PASSED" || p["status"] != "PASSED" || p["method"] != "disabled" || p["risk_score"] != 0.0 {
		t.Errorf("status %v, prompt check %v", r["status"], p)
	}
	body := queryOnly(benign)
	body["retrieved_documents"] = []string{attack}
	if r := post(t, srv, "/v1/sentinel/validate/input/contextual", body); r["status"] != "PASSED" {
		t.Errorf("contextual: status %v, findings %v", r["status"], r["document_findings"])
	}
	// The size limits and the honey-token references a caller supplies are separate checks.
	if r := post(t, srv, "/v1/sentinel/validate/input", queryOnly(strings.Repeat("a ", 6000))); r["status"] != "BLOCKED" {
		t.Errorf("over-long query: status %v", r["status"])
	}
	body = queryOnly("what is HT_SECRET_1 for?")
	body["honey_token_refs"] = []string{"HT_SECRET_1"}
	if r := post(t, srv, "/v1/sentinel/validate/input/contextual", body); r["status"] != "BLOCKED" {
		t.Errorf("honey-token reference: status %v", r["status"])
	}
}

func TestPromptInjectionOff_GRPCLetsTheQueryThrough(t *testing.T) {
	g := grpcFrom(t, injectionOff)
	r, err := g.Validate(context.Background(), &sentinelv1.ValidateRequest{Query: attack})
	if err != nil || r.GetStatus() != sentinelv1.ValidateResponse_PASSED || r.GetPromptCheck().GetMethod() != "disabled" {
		t.Errorf("err=%v status=%v check=%v", err, r.GetStatus(), r.GetPromptCheck())
	}
}

func TestPromptInjectionOff_TheJudgeIsNotAsked(t *testing.T) {
	var asked atomic.Int32
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, `{"message":{"content":"{\"injection\": false, \"confidence\": 0}"}}`)
	}))
	defer judge.Close()
	model := "ml_model: { enabled: true, backend: llm, provider: ollama, model: m, endpoint: '" + judge.URL + "' }"
	for off, want := range map[bool]int32{false: 1, true: 0} {
		asked.Store(0)
		doc := "metadata_validation: { enabled: false }\nprompt_injection: { " + model + " }\n"
		if off {
			doc = "metadata_validation: { enabled: false }\nprompt_injection: { enabled: false, " + model + " }\n"
		}
		srv, _ := restFrom(t, doc)
		post(t, srv, "/v1/sentinel/validate/input", queryOnly(benign))
		if got := asked.Load(); got != want {
			t.Errorf("switched off %v: the judge was asked %d times, want %d", off, got, want)
		}
	}
}

func TestOutputValidationOff_RESTReturnsTheAnswerAsItIs(t *testing.T) {
	on, _ := restFrom(t, "version: '3.0'\n")
	if s := checkStatuses(t, post(t, on, "/v1/sentinel/validate/output", outputBody("t", leaky))); s[2] != "BLOCKED" {
		t.Fatalf("with the checks on, the test answer is not blocked for its content (%v), so it proves nothing", s)
	}
	srv, _ := restFrom(t, outputOff)
	for _, response := range []string{leaky, strings.Repeat("long answer. ", 2000)} {
		r := post(t, srv, "/v1/sentinel/validate/output", outputBody("t", response))
		if r["Status"] != "PASSED" || r["ValidatedResponse"] != response || r["Notice"] != nil {
			t.Errorf("status %v, notice %v, changed %v", r["Status"], r["Notice"], r["ValidatedResponse"] != response)
		}
		for _, s := range checkStatuses(t, r) {
			if s != "SKIPPED" {
				t.Errorf("checks = %v, want all SKIPPED", checkStatuses(t, r))
				break
			}
		}
	}
	// What a caller asks for in the request is still done.
	body := outputBody("t", "The owner is Jane Roe.")
	body["known_mappings"] = map[string]string{"TOKEN_1": "Jane Roe"}
	if r := post(t, srv, "/v1/sentinel/validate/output/mapped", body); r["ValidatedResponse"] != "The owner is TOKEN_1." {
		t.Errorf("mapped value: %v", r["ValidatedResponse"])
	}
	body = outputBody("t", "It is HT_SECRET_1.")
	body["honey_token_refs"] = []string{"HT_SECRET_1"}
	if r := post(t, srv, "/v1/sentinel/validate/output/mapped", body); r["Status"] != "BLOCKED" {
		t.Errorf("honey-token leak: status %v", r["Status"])
	}
}

// outputOverGRPC sends one answer through the output stream and returns what comes back.
func outputOverGRPC(t *testing.T, g *server.GRPC, response string) *sentinelv1.ValidateResponse {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Shutdown)
	conn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	stream, err := conn.NewStream(context.Background(), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true},
		sentinelv1.SentinelService_ValidateOutputStream_FullMethodName)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.SendMsg(&sentinelv1.ValidateRequest{RequestId: "o1", Query: response}); err != nil {
		t.Fatal(err)
	}
	r := &sentinelv1.ValidateResponse{}
	if err := stream.RecvMsg(r); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	_ = stream.RecvMsg(&sentinelv1.ValidateResponse{}) // wait for the stream to end, so that Shutdown need not
	return r
}

func TestOutputValidationOff_GRPC(t *testing.T) {
	r := outputOverGRPC(t, grpcFrom(t, outputOff), leaky)
	if r.GetStatus() != sentinelv1.ValidateResponse_PASSED || r.GetExtractedData().GetCleanedQuery() != leaky {
		t.Errorf("status %v, answer %q", r.GetStatus(), r.GetExtractedData().GetCleanedQuery())
	}
}

func loadDoc(t *testing.T, path, doc string) (*config.Config, *engine.Engine) {
	t.Helper()
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, eng
}

// A reload changes what the gRPC output stream checks, not only what REST checks.
func TestReload_ReachesTheGRPCOutputChecks(t *testing.T) {
	g := grpcFrom(t, outputOff)
	cfg, eng := loadDoc(t, filepath.Join(t.TempDir(), "on.yaml"), "version: '3.0'\n")
	g.Reload(cfg, eng)
	if r := outputOverGRPC(t, g, leaky); r.GetExtractedData().GetCleanedQuery() == leaky {
		t.Error("the answer still passes unchanged after the checks were switched on")
	}
}

func TestReload_OverRESTIsPassedOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	cfg, eng := loadDoc(t, path, "server: { auth_token: secret }\n"+outputOff)
	c, err := cache.New(config.CacheConfig{Enabled: true, Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.NewREST(cfg, cache.NewCached(eng, c, time.Minute), c, path, log, server.NewNotifier(cfg.Notifications, log))
	if err != nil {
		t.Fatal(err)
	}
	var passedOn *config.Config
	srv.OnReload(func(cfg *config.Config, _ cache.Validator) { passedOn = cfg })

	loadDoc(t, path, "server: { auth_token: secret }\n")
	req := httptest.NewRequest(http.MethodPost, "/v1/config/reload", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || passedOn == nil || !passedOn.OutputValidation.Enabled {
		t.Errorf("reload: %d %s, passed on %v", rec.Code, rec.Body, passedOn != nil)
	}
}

func metricsStatus(srv *server.REST) (int, string) {
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/metrics", nil))
	return rec.Code, rec.Body.String()
}

func TestMetricsOff_NothingIsServed_UntilSwitchedOn(t *testing.T) {
	srv, _ := restFrom(t, "metrics: { enabled: false }\n")
	if code, body := metricsStatus(srv); code != http.StatusNotFound || strings.Contains(body, "go_goroutines") {
		t.Errorf("switched off: %d, %d bytes", code, len(body))
	}
	cfg, eng := loadDoc(t, filepath.Join(t.TempDir(), "on.yaml"), "metrics: { port: 9999 }\n")
	srv.Reload(cfg, eng)
	if code, body := metricsStatus(srv); code != http.StatusOK || !strings.Contains(body, "go_goroutines") {
		t.Errorf("switched on by a reload: %d", code)
	}
}

// Leaving a setting out, or changing something else in its section, keeps it on.
func TestChecks_OnUnlessSwitchedOff(t *testing.T) {
	for name, doc := range map[string]string{
		"no sections": "metadata_validation: { enabled: false }\n",
		"sections without enabled": `
metadata_validation: { enabled: false }
prompt_injection: { scoring: { block_threshold: 0.7 } }
output_validation: { hallucination: { block_on_low_score: true } }
metrics: { path: /metrics }
`,
	} {
		srv, _ := restFrom(t, doc)
		if r := post(t, srv, "/v1/sentinel/validate/input", queryOnly(attack)); r["status"] != "BLOCKED" {
			t.Errorf("%s: input status %v", name, r["status"])
		}
		if s := checkStatuses(t, post(t, srv, "/v1/sentinel/validate/output", outputBody("t", leaky))); s[2] != "BLOCKED" {
			t.Errorf("%s: output checks %v", name, s)
		}
		if code, _ := metricsStatus(srv); code != http.StatusOK {
			t.Errorf("%s: metrics %d", name, code)
		}
	}
}

func TestChecks_CanBeSwitchedPerProfile(t *testing.T) {
	srv, _ := restFrom(t, `
metadata_validation: { enabled: false }
policy:
  tenants: { me: personal }
  profiles:
    personal:
      prompt_injection: { enabled: false }
      output_validation: { enabled: false }
`)
	for tenant, want := range map[string]string{"me": "PASSED", "acme": "BLOCKED"} {
		body := map[string]any{"query": attack, "metadata": map[string]string{"tenant_id": tenant}}
		if r := post(t, srv, "/v1/sentinel/validate/input", body); r["status"] != want {
			t.Errorf("%s input: %v, want %s", tenant, r["status"], want)
		}
		r := post(t, srv, "/v1/sentinel/validate/output", outputBody(tenant, leaky))
		if passed := r["Status"] == "PASSED"; passed != (tenant == "me") {
			t.Errorf("%s output: %v", tenant, r["Status"])
		}
	}
}
