package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/zafrem/bastion-sentinel/config"
)

func TestDisabledChecks_NamesWhatIsOff(t *testing.T) {
	if got := config.Default().DisabledChecks(); len(got) != 0 {
		t.Errorf("by default: %v", got)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(`
output_validation: { enabled: false }
policy:
  profiles:
    open: { prompt_injection: { enabled: false }, metadata_validation: { enabled: false } }
    strict: { output_validation: { enabled: true } }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"output_validation",
		"prompt_injection (profile open)",
		"metadata_validation (profile open)",
		"output_validation (profile open)",
	}
	if got := cfg.DisabledChecks(); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
