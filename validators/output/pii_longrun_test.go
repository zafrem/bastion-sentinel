package output_test

// The generic rules for secrets find any long run of letters, digits and punctuation. A run counts only when it mixes
// letters and digits and is not a path, link or name built from plain parts.

import (
	"slices"
	"strings"
	"testing"

	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/validators/output"
)

var longRunRules = []string{"generic_token_01", "generic_api_key_01"}

func TestPII_PathsLinksAndNamesAreNotSecrets(t *testing.T) {
	d := shippedPII(t)
	for _, text := range []string{
		"See docs/configuration.md for the settings.", "Edit /etc/nginx/nginx.conf and reload.",
		"Open https://example.com/help/getting-started for more.", "Run kubectl get pods --all-namespaces.",
		"The function handleOutputWithMappings does this.", "Set TRACKER_SQLITE_PATH=/var/lib/tracker/tracker.db first.",
		"This is about internationalization support.", "Use the flag --no-install-recommends.",
		"Install github.com/go-chi/chi/v5 with go get.",
		// With digits, still built from plain parts: words, numbers, and words ending in a number.
		"Read docs/2026-11-29-release-notes-v2.md today.", "Look in /usr/lib/python3.11/site-packages now.",
		"Build for x86_64-unknown-linux-gnu first.", "Open https://example.com/api/v2/users/1024 now.",
		"Set MAX_RETRIES_PER_REQUEST_V2=15 there.",
		// Letters or digits alone.
		"The word is ABCDEFGHIJKLMNOPQRSTUVWX.",
	} {
		r := d.Check(text)
		for _, rule := range longRunRules {
			if slices.Contains(rules(r), rule) {
				t.Errorf("%q: found by %s: %+v", text, rule, r.Incidents)
			}
		}
		if len(r.Incidents) != 0 {
			t.Errorf("%q: masked: %+v", text, r.Incidents)
		}
	}
}

// Made-up values in the shapes secrets take.
func TestPII_SecretsAreStillMasked(t *testing.T) {
	d := shippedPII(t)
	for shape, value := range map[string]string{
		"letters and digits":     "q7Hd2kLm9Pz4Rt6Wv1Xc8Nb3",
		"hexadecimal":            "9f2c4a7e1b8d3f6a0c5e9b2d7f4a1c8e",
		"shortest":               "a1b2c3d4e5f6a7b8c9d0",
		"digits at the end only": "qwertyuiopasdfghjkl42",
		"word prefix":            "demo_value_q7Hd2kLm9Pz4Rt6Wv1Xc8Nb3",
		"dotted parts":           "q7Hd2kLm9Pz4.Rt6Wv1Xc8Nb3.Yt5Gh0Jk2",
		"with slashes":           "qHdkLmPz/R7TWVXC/nbYtGhJkQwErTy",
		"padded":                 "cTdIZDJrTG05UHo0UnQ2V3Y=",
		"in a path":              "/reset/q7Hd2kLm9Pz4Rt6Wv1Xc8Nb3",
		"in a link":              "//example.com/s/9f2c4a7e1b8d3f6a0c5e9b2d7f4a1c8e/view",
		"identifier":             "550e8400-e29b-41d4-a716-446655440000",
	} {
		for _, text := range []string{value, "Here it is: " + value + " (keep it).", "It is " + value + ".", "see --" + value} {
			got, _ := d.Sanitize(text, d.Check(text).Incidents)
			if strings.Contains(got, value) {
				t.Errorf("%s: %q still shows the value: %q", shape, text, got)
			}
		}
	}
}

// Each of the two rules still finds a secret of its own length. Other rules also match these values, so each is run
// alone here.
func TestPII_EachLongRunRuleStillFindsSecrets(t *testing.T) {
	all, err := output.LoadExternalPatterns(config.Default().OutputValidation.PIIReemergence.ExternalPatternsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range longRunRules {
		i := slices.IndexFunc(all, func(p config.PIIPatternConfig) bool { return p.ID == rule })
		if i < 0 {
			t.Fatalf("no rule %s", rule)
		}
		d, err := output.NewPIIDetector(config.PIIReemergenceConfig{Patterns: []config.PIIPatternConfig{all[i]}})
		if err != nil {
			t.Fatal(err)
		}
		for text, want := range map[string]bool{
			"It is q7Hd2kLm9Pz4Rt6Wv1Xc8Nb3Yt5Gh0Jk2.":        true,
			"It is demo_q7Hd2kLm9Pz4Rt6Wv1Xc8Nb3Yt5Gh0Jk2.":   true,
			"It is /usr/lib/python3/dist/site/packages/v2/a.": false,
			"It is ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJ.":     false,
			"It is 1234567890123456789012345678901234.":       false,
		} {
			if got := len(d.Check(text).Incidents) > 0; got != want {
				t.Errorf("%s: %q found %v, want %v", rule, text, got, want)
			}
		}
	}
}
