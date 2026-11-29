package output_test

// The bundled rules are written to judge a value on its own, but a response is searched, so a rule made of bare
// letters and digits also finds words. Identity numbers always hold a digit.

import (
	"slices"
	"strings"
	"testing"

	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/types"
	"github.com/zafrem/bastion-sentinel/validators/output"
)

func shippedPII(t *testing.T) *output.PIIDetector {
	t.Helper()
	d, err := output.NewPIIDetector(config.Default().OutputValidation.PIIReemergence)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// rules returns the IDs of the rules behind a result's findings, reported ones included.
func rules(r types.PIICheckResult) []string {
	var ids []string
	for _, i := range append(slices.Clone(r.Incidents), r.Reported...) {
		ids = append(ids, i.RuleIDs...)
	}
	return ids
}

func TestPII_CapitalWordsAreNotIdentityNumbers(t *testing.T) {
	d := shippedPII(t)
	for _, text := range []string{
		"IMPORTANT: restart the service after saving.", "WARNING: this cannot be undone.",
		"Reset your PASSWORD from the settings page.", "Please read the README before you start.",
		"SECURITY and PRIVACY settings are under ACCOUNT.", "CONFIDENTIAL: for internal use only.",
		"The ENGINEERING team owns this.", "Our review is QUARTERLY.", "CHARACTERISTICS are listed below.",
	} {
		if r := d.Check(text); len(r.Incidents) != 0 {
			t.Errorf("%q: %+v", text, r.Incidents)
		}
	}
}

func TestPII_IdentityNumbersAreStillMasked(t *testing.T) {
	d := shippedPII(t)
	for rule, values := range map[string][]string{
		"generic_passport":           {"A1234567", "ZZ9988776", "123456"},
		"germany_personalausweis_01": {"L01X00T47", "T22000129"},
		"passport_germany_01":        {"C01X00T47"},
		"passport_uk_01":             {"ABC123DEF456"},
	} {
		for _, value := range values {
			// On its own, in a sentence, in brackets, and with a Korean particle attached.
			for _, text := range []string{value, "Number " + value + " was issued.", "(" + value + ")", "번호는 " + value + "입니다"} {
				if got, _ := d.Sanitize(text, d.Check(text).Incidents); strings.Contains(got, value) {
					t.Errorf("%s: %q still shows the number: %q", rule, text, got)
				}
			}
		}
	}
}

// A passport number is not part of a longer word or number.
func TestPII_GenericPassportNeedsTheWholeWord(t *testing.T) {
	d := shippedPII(t)
	for _, text := range []string{"ref 12345678901234567890", "key ABCDEF123456789012", "code 0x80070057", "x1234567y"} {
		if ids := rules(d.Check(text)); slices.Contains(ids, "generic_passport") {
			t.Errorf("%q: found by %v", text, ids)
		}
	}
}
