package industry

import (
	"context"
	"testing"
)

// "redact" leaves nothing a filter looks for, and says what the text becomes.
func TestRedact_EveryMatch(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"hipaa", "SSN 123-45-6789, MRN 1234567, diagnosis pending", "SSN [HIPAA-REDACTED], [HIPAA-REDACTED], [HIPAA-REDACTED] pending"},
		{"pci", "Card number 4111111111111111 CVV 123", "[PCI-REDACTED] [PCI-REDACTED] [PCI-REDACTED]"},
		{"itar", "ITAR rules on Munitions and munitions", "[ITAR-REDACTED] rules on [ITAR-REDACTED] and [ITAR-REDACTED]"},
		// A placeholder names the filter, which is itself a word the GDPR filter looks for.
		{"gdpr", "personal data under GDPR, ask the DPO", "[GDPR-REDACTED] under [GDPR-REDACTED], ask the [GDPR-REDACTED]"},
	} {
		d, err := NewBuiltin(c.name, "redact").Filter(context.Background(), FilterRequest{Text: c.text})
		if err != nil || !d.Allowed || d.Action != FilterRedact || d.Modified != c.want {
			t.Errorf("%s: %+v %v, want %q", c.name, d, err, c.want)
		}
	}
}

// Matches that overlap are replaced as one, leaving no part of either.
func TestRedact_Overlap(t *testing.T) {
	d, err := NewBuiltinWithOverrides("pci", "redact", []string{`abc\d`, `\d{4}x`, `zz`}, nil).
		Filter(context.Background(), FilterRequest{Text: "<abc1234x> zzzz"})
	if want := "<[PCI-REDACTED]> [PCI-REDACTED][PCI-REDACTED]"; err != nil || d.Modified != want {
		t.Errorf("%+v %v, want %q", d, err, want)
	}
}
