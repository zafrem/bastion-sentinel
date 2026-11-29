package config_test

// A key the configuration does not know is refused: ignored, a misspelt one would leave a protection off, or a default
// in force, without a word.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zafrem/bastion-sentinel/config"
)

func loadStrict(t *testing.T, doc string) (*config.Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Load(p)
}

func TestLoad_UnknownKeys(t *testing.T) {
	for name, c := range map[string]struct{ doc, says string }{
		"a misspelt section":   {"industy: {enabled: true}\n", `line 1: unknown key "industy"`},
		"a misspelt token":     {"server:\n  auth_tokn: secret\n", `line 2: unknown key "auth_tokn"`},
		"deep down":            {"prompt_injection:\n  scoring:\n    block_treshold: 0.2\n", `line 3: unknown key "block_treshold"`},
		"in a list":            {"prompt_injection:\n  regex_rules:\n    - {id: a, patern: x}\n", `line 3: unknown key "patern"`},
		"in a map":             {"industry:\n  tenant_overrides:\n    acme: {filter: [hipaa]}\n", `line 3: unknown key "filter"`},
		"in a field rule":      {"metadata_validation:\n  field_rules:\n    user_id: {max_len: 3}\n", `line 3: unknown key "max_len"`},
		"capitals":             {"Server: {rest_port: 1}\n", `line 1: unknown key "Server"`},
		"a wrapper":            {"sentinel:\n  industry: {enabled: true}\n", `line 1: unknown key "sentinel"`},
		"a profile":            {"policy:\n  profiles:\n    strict: {prompt_injecton: {}}\n", `prompt_injecton`},
		"beside profiles":      {"policy: {default_profil: strict}\n", `unknown key "default_profil"`},
		"in a second document": {"server: {rest_port: 1}\n---\nindustry: {enabled: true}\n", "more than one YAML document"},
		"after an empty one":   {"server: {rest_port: 1}\n---\n---\nindustry: {enabled: true}\n", "more than one YAML document"},
		"a broken second one":  {"server: {rest_port: 1}\n---\n{\n", "yaml"},
	} {
		if _, err := loadStrict(t, c.doc); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want an error saying %q", name, err, c.says)
		}
	}
}

// Every unknown key is named at once, beside whatever else is wrong with a value.
func TestLoad_NamesEveryUnknownKey(t *testing.T) {
	_, err := loadStrict(t, "server:\n  auth_tokn: s\n  rest_port: many\nindusty: {}\n")
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{`line 2: unknown key "auth_tokn"`, "line 3: cannot unmarshal", `line 4: unknown key "industy"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%v\nlacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "config.") {
		t.Errorf("names Go types: %v", err)
	}
}

func TestLoad_Accepted(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":            "",
		"comments only":    "# nothing yet\n",
		"empty sections":   "server:\nindustry: {}\n",
		"document markers": "---\nserver: {rest_port: 1}\n---\n",
		"anchors":          "server: &s {rest_port: 1}\nmetrics: {enabled: true}\n",
		"a new field rule": "metadata_validation:\n  field_rules:\n    session: {type: string}\n",
	} {
		cfg, err := loadStrict(t, doc)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if cfg.PromptInjection.Scoring.BlockThreshold != config.Default().PromptInjection.Scoring.BlockThreshold ||
			len(cfg.MetadataValidation.FieldRules) < len(config.Default().MetadataValidation.FieldRules) {
			t.Errorf("%s: the defaults were lost", name)
		}
	}
}

// The configurations that ship with the repository, and the examples in the documents, load.
func TestLoad_ShippedExamples(t *testing.T) {
	if _, err := config.Load("../tests/integration/config.yaml"); err != nil {
		t.Error(err)
	}
	fence := regexp.MustCompile("(?s)```ya?ml\n(.*?)\n```")
	for _, name := range []string{"../README.md", "../docs/configuration.md", "../docs/prompt-injection-detection.md", "../docs/metadata-filtering.md"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		found := fence.FindAllStringSubmatch(string(text), -1)
		if len(found) == 0 {
			t.Errorf("%s: no examples found", name)
		}
		for _, m := range found {
			if _, err := loadStrict(t, m[1]+"\n"); err != nil {
				t.Errorf("%s: %v\n%s", name, err, m[1])
			}
		}
	}
}
