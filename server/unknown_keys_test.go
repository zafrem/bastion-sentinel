package server_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A reload with a misspelt key is refused with the key's name, and the settings in force stay.
func TestUnknownKeys_ReloadKeepsTheOldSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	write := func(doc string) {
		if err := os.WriteFile(path, []byte("server: {auth_token: secret}\n"+doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("industry: {enabled: true, filters: [{builtin: hipaa}]}\n")
	srv := restAt(t, path)
	write("industry: {enable: true, filters: [{builtin: hipaa}]}\n")
	if code, raw := reload(t, srv, "secret"); code == http.StatusOK || !strings.Contains(raw, "enable") {
		t.Errorf("reload: HTTP %d %s", code, raw)
	}
	if code, _ := askAs(t, srv, "secret", phiQuery); code != http.StatusUnprocessableEntity {
		t.Errorf("after the refused reload: HTTP %d", code)
	}
}
