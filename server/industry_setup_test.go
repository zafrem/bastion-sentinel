package server_test

// An industry filter that is configured either works as written or the configuration is refused.

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zafrem/bastion-sentinel/engine"
)

func setup(entry string) string {
	return "industry:\n  enabled: true\n  filters:\n    - {builtin: pci}\n    - " + entry + "\n"
}

func TestIndustrySetup_Refused(t *testing.T) {
	for name, c := range map[string]struct{ entry, says string }{
		"a misspelt builtin": {`{builtin: hippa}`, `industry.filters[1]: no built-in filter is named "hippa" (built-ins: gdpr, hipaa, itar, pci)`},
		"capitals":           {`{builtin: HIPAA}`, `no built-in filter is named "HIPAA"`},
		"no builtin":         {`{id: phi}`, `industry.filters[1]: no built-in filter is named ""`},
		"a misspelt key":     {`{bulitin: hipaa}`, `no built-in filter is named ""`},
		"a broken pattern":   {`{builtin: hipaa, patterns: ['ok', '(unclosed']}`, `industry.filters[1]: pattern 2: error parsing regexp`},
		"an empty pattern":   {`{builtin: gdpr, patterns: ['']}`, `industry.filters[1]: pattern 1 is empty`},
		"an empty keyword":   {`{builtin: itar, keywords: [munitions, ' ']}`, `industry.filters[1]: keyword 2 is empty`},
		// Either list given to the other kind of filter would be ignored.
		"keywords for patterns": {`{builtin: hipaa, keywords: [atlas]}`, `industry.filters[1]: hipaa takes patterns, not keywords`},
		"patterns for keywords": {`{builtin: itar, patterns: [atlas]}`, `industry.filters[1]: itar takes keywords, not patterns`},
		"a plugin":              {`{id: mine, plugin_path: /opt/mine.so}`, `industry.filters[1]: plugins are not supported`},
		"a plugin and builtin":  {`{builtin: hipaa, plugin_path: /opt/mine.so}`, `industry.filters[1]: plugins are not supported`},
	} {
		if _, err := engine.New(loadConfig(t, setup(c.entry))); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want an error saying %q", name, err, c.says)
		}
	}
}

func TestIndustrySetup_Accepted(t *testing.T) {
	for name, doc := range map[string]string{
		"empty lists":          setup(`{builtin: hipaa, patterns: [], keywords: []}`),
		"own patterns":         setup(`{builtin: gdpr, patterns: ['(?i)atlas', '\d{9}']}`),
		"own keywords":         setup(`{builtin: itar, keywords: [Atlas]}`),
		"blocking mode":        setup(`{builtin: hipaa, mode: blocking}`),
		"an audit-only plugin": setup(`{id: mine, plugin_path: /opt/mine.so, mode: async}`),
		"the extension off":    strings.Replace(setup(`{builtin: hippa, patterns: ['(']}`), "enabled: true", "enabled: false", 1),
	} {
		if _, err := engine.New(loadConfig(t, doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestIndustrySetup_ReloadKeepsTheOldFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	write := func(entry string) {
		if err := os.WriteFile(path, []byte("server: {auth_token: secret}\n"+setup(entry)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{builtin: hipaa}`)
	srv := restAt(t, path)
	write(`{builtin: hipaa, patterns: ['(unclosed']}`)
	if code, raw := reload(t, srv, "secret"); code == http.StatusOK || !strings.Contains(raw, "pattern 1") {
		t.Errorf("reload: HTTP %d %s", code, raw)
	}
	if code, _ := askAs(t, srv, "secret", phiQuery); code != http.StatusUnprocessableEntity {
		t.Errorf("after the refused reload: HTTP %d", code)
	}
}
