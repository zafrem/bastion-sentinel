package industry

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func chosen(r *Registry, tenant string) string {
	var out []string
	for _, f := range r.FiltersForTenant(tenant) {
		out = append(out, f.(*stubFilter).id+":"+map[bool]string{true: "second", false: "first"}[f.Priority() > 100])
	}
	return strings.Join(out, " ")
}

// A tenant list names filters by the id they were configured with or by their own, which several may share.
func TestRegistry_TenantNames(t *testing.T) {
	r := NewRegistry()
	r.RegisterFilterAs("phi_strict", &stubFilter{"hipaa", 101})
	r.RegisterFilterAs("phi", &stubFilter{"hipaa", 100})
	r.RegisterFilterAs("cards", &stubFilter{"pci", 130})
	r.RegisterFilterAs("", &stubFilter{"gdpr", 90})
	for tenant, c := range map[string]struct {
		names []string
		want  string
	}{
		"by id":           {[]string{"phi_strict"}, "hipaa:second"},
		"by filter name":  {[]string{"hipaa"}, "hipaa:first hipaa:second"},
		"in listed order": {[]string{"cards", "phi"}, "pci:second hipaa:first"},
		"named twice":     {[]string{"phi", "hipaa", "phi"}, "hipaa:first hipaa:second"},
		"no name":         {[]string{""}, ""},
	} {
		r.SetTenantFilters(tenant, c.names)
		if got := chosen(r, tenant); got != c.want {
			t.Errorf("%s %v: %q, want %q", tenant, c.names, got, c.want)
		}
	}
	if got := chosen(r, "unlisted"); !slices.Equal(strings.Fields(got), []string{"gdpr:first", "hipaa:first", "hipaa:second", "pci:second"}) {
		t.Errorf("all filters by priority: %q", got)
	}
}

// Keywords match whatever their capitals and those of the text.
func TestITAR_KeywordCapitals(t *testing.T) {
	keywords := []string{"Project Atlas", "XK-9"}
	for _, text := range []string{"about project atlas", "ABOUT PROJECT ATLAS", "the xk-9 seeker", "the XK-9 seeker"} {
		d, err := NewBuiltinWithOverrides("itar", "block", nil, keywords).Filter(context.Background(), FilterRequest{Text: text})
		if err != nil || d.Allowed {
			t.Errorf("%q passed: %+v %v", text, d, err)
		}
	}
	d, _ := NewBuiltinWithOverrides("itar", "redact", nil, keywords).Filter(context.Background(), FilterRequest{Text: "Project ATLAS uses xk-9."})
	if want := "[ITAR-REDACTED] uses [ITAR-REDACTED]."; d.Modified != want {
		t.Errorf("%q, want %q", d.Modified, want)
	}
	if !slices.Equal(keywords, []string{"Project Atlas", "XK-9"}) {
		t.Errorf("the configured list was changed: %q", keywords)
	}
}
