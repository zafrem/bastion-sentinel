package server_test

// A tenant's filter list never leaves the tenant, without saying so, with fewer filters than it names.

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zafrem/bastion-sentinel/cache"
	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/engine"
	"github.com/zafrem/bastion-sentinel/server"
)

const phiQuery = "The patient diagnosis is attached"

func named(tenants string) string {
	return `
industry:
  enabled: true
  filters:
    - {id: hipaa_phi, builtin: hipaa, action_on_match: block}
    - {id: itar_audit, builtin: itar, mode: async}
  tenant_overrides: ` + tenants + "\n"
}

func TestIndustryNames_IDOrBuiltin(t *testing.T) {
	for list, want := range map[string]int{
		"[hipaa_phi]":             http.StatusUnprocessableEntity,
		"[hipaa]":                 http.StatusUnprocessableEntity,
		"[hipaa_phi, itar_audit]": http.StatusUnprocessableEntity,
		"[itar]":                  http.StatusOK, // only the audit filter, which does nothing yet
		"[]":                      http.StatusOK,
	} {
		srv, _ := restFrom(t, named("{acme: {filters: "+list+"}}"))
		if code, raw, _ := rawPost(t, srv, "/v1/validate", inputBody("acme", phiQuery)); code != want {
			t.Errorf("%s: HTTP %d %s", list, code, raw)
		}
	}
}

func TestIndustryNames_Refused(t *testing.T) {
	for name, c := range map[string]struct{ doc, says string }{
		"a misspelt name":      {named("{acme: {filters: [hipaa, hippa_phi]}}"), `tenant_overrides.acme: no filter is named "hippa_phi"`},
		"a builtin not set up": {named("{acme: {filters: [pci]}}"), `no filter is named "pci"`},
		"an empty name":        {named(`{acme: {filters: [""]}}`), `no filter is named ""`},
		"an empty name, with an entry that has no id": {`
industry:
  enabled: true
  filters: [{builtin: hipaa}]
  tenant_overrides: {acme: {filters: [""]}}
`, `no filter is named "" (names: hipaa)`},
		"a misspelt key":         {named("{acme: {filter: [hipaa]}}"), "tenant_overrides.acme: list its filters"},
		"nothing about a tenant": {named("{acme: }"), "tenant_overrides.acme: list its filters"},
		"a filter that cannot be built": {`
industry:
  enabled: true
  filters: [{id: phi, builtin: hippa}]
  tenant_overrides: {acme: {filters: [phi]}}
`, `no filter is named "phi"`},
	} {
		if _, err := engine.New(loadConfig(t, c.doc)); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want an error saying %q", name, err, c.says)
		}
	}
	// With the extension switched off nothing runs, so there is nothing to refuse.
	off := strings.Replace(named("{acme: {filters: [nope]}}"), "enabled: true", "enabled: false", 1)
	if _, err := engine.New(loadConfig(t, off)); err != nil {
		t.Errorf("switched off: %v", err)
	}
}

// A reload that names an unknown filter is refused, and the filters in force stay.
func TestIndustryNames_ReloadKeepsTheOldFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	write := func(doc string) {
		if err := os.WriteFile(path, []byte("server: {auth_token: secret}\n"+doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(named("{acme: {filters: [hipaa]}}"))
	srv := restAt(t, path)
	write(named("{acme: {filters: [hippa]}}"))
	code, raw := reload(t, srv, "secret")
	if code == http.StatusOK || !strings.Contains(raw, "hippa") {
		t.Errorf("reload: HTTP %d %s", code, raw)
	}
	if code, _ := askAs(t, srv, "secret", phiQuery); code != http.StatusUnprocessableEntity {
		t.Errorf("after the refused reload: HTTP %d", code)
	}
}

// restAt serves the configuration in a file, so that it can be reloaded.
func restAt(t *testing.T, path string) *server.REST {
	t.Helper()
	cfg := loadConfig(t, read(t, path))
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := cache.New(config.CacheConfig{Enabled: true, Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.NewREST(cfg, cache.NewCached(eng, c, time.Minute), c, path, log, server.NewNotifier(cfg.Notifications, log))
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func authorised(srv *server.REST, token, path string, body []byte) (int, string) {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func reload(t *testing.T, srv *server.REST, token string) (int, string) {
	t.Helper()
	return authorised(srv, token, "/v1/config/reload", nil)
}

func askAs(t *testing.T, srv *server.REST, token, query string) (int, string) {
	t.Helper()
	body, err := json.Marshal(inputBody("acme", query))
	if err != nil {
		t.Fatal(err)
	}
	return authorised(srv, token, "/v1/validate", body)
}
