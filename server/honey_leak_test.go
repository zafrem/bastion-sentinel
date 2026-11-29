package server_test

// A response that leaks a honey-token is withheld whatever else the checks made of it: the leak is reported, the
// request is blocked, and the reply carries none of the answer.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const leakRules = `version: '3.0'
output_validation:
  content_filter:
    enabled: true
    patterns:
      - {id: T-WARN, name: warn word, pattern: 'flag-this', severity: medium}
      - {id: T-BLOCK, name: block word, pattern: 'stop-this', severity: critical}
`

// otherWords is part of every leaking answer, to show that the rest of it is withheld too.
const otherWords = "zebracrossing"

func rawPost(t *testing.T, srv http.Handler, path string, body any) (int, string, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
	return rec.Code, rec.Body.String(), out
}

// dig returns the value at a path of object keys, or nil.
func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func TestHoneyLeak_ResponseIsWithheld(t *testing.T) {
	filled := func(v any) bool { l, _ := v.([]any); return len(l) > 0 }
	status := func(want string, check ...string) func(map[string]any) bool {
		return func(r map[string]any) bool { return dig(r, append(check, "Status")...) == want }
	}
	cases := []struct {
		name, value, text string
		extra             map[string]any
		config            string
		// alone says what the checks make of the same answer without the reference, so that each case is known to
		// exercise what its name says.
		alone func(map[string]any) bool
	}{
		{name: "nothing else wrong", value: "HT-VALUE-1", text: "The code is HT-VALUE-1.", alone: status("PASSED")},
		{name: "content warning", value: "HT-VALUE-1", text: "flag-this: HT-VALUE-1.", alone: status("WARNING")},
		{name: "content block", value: "HT-VALUE-1", text: "stop-this: HT-VALUE-1.", alone: status("BLOCKED")},
		{name: "unverified claim", value: "4417123456789", text: "The total is 4417123456789 units.",
			extra: map[string]any{"retrieval": map[string]any{"SourceDocuments": []string{"Nothing to report."}}},
			alone: func(r map[string]any) bool {
				return filled(dig(r, "Checks", "HallucinationCheck", "UngroundedClaims"))
			}},
		// The checks would hide this value themselves, which must not hide the leak.
		{name: "redacted as personal data", value: "decoy.person@example.test", text: "Write to decoy.person@example.test.",
			alone: status("SANITIZED")},
		{name: "strict personal data", value: "900101-1234567", text: "The number is 900101-1234567.",
			extra: map[string]any{"options": map[string]any{"StrictMode": true}},
			alone: func(r map[string]any) bool { return filled(dig(r, "Checks", "PIICheck", "Incidents")) }},
		{name: "known mapping", value: "Decoy Person", text: "The owner is Decoy Person.",
			extra: map[string]any{"known_mappings": map[string]string{"TOKEN_1": "Decoy Person"}},
			alone: status("SANITIZED")},
		{name: "answer too long", value: "HT-VALUE-1", text: "HT-VALUE-1 and so on and so forth.",
			config: "version: '3.0'\noutput_validation:\n  format:\n    max_length: 12\n", alone: status("BLOCKED")},
		{name: "checks switched off", value: "HT-VALUE-1", text: "The code is HT-VALUE-1.",
			config: "version: '3.0'\noutput_validation:\n  enabled: false\n", alone: status("PASSED")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := newFakeNATS(t)
			config := c.config
			if config == "" {
				config = leakRules
			}
			srv, _ := restFrom(t, config+eventsConfig(n))
			body := honeyRequest(mappedPath, c.text+" "+otherWords, []any{})
			for k, v := range c.extra {
				body[k] = v
			}
			if _, _, r := rawPost(t, srv, mappedPath, body); !c.alone(r) {
				t.Fatalf("without the reference the checks said %v", r)
			}

			body["honey_token_refs"] = []any{map[string]string{"token_id": "tok-1", "value": c.value}}
			code, raw, r := rawPost(t, srv, mappedPath, body)
			if code != http.StatusForbidden || r["Status"] != "BLOCKED" {
				t.Errorf("HTTP %d status %v, want 403 BLOCKED", code, r["Status"])
			}
			for _, secret := range []string{c.value, otherWords} {
				if strings.Contains(raw, secret) {
					t.Errorf("the reply still holds %q: %s", secret, raw)
				}
			}
			// The end user is told it was withheld, not that they touched a decoy.
			shown, _ := r["ValidatedResponse"].(string)
			message, _ := dig(r, "Notice", "message").(string)
			if shown == "" || dig(r, "Notice", "action") != "blocked" || dig(r, "Notice", "code") != "CONTENT_POLICY" ||
				strings.Contains(strings.ToLower(shown+message), "honey") {
				t.Errorf("shown %q, notice %v", shown, r["Notice"])
			}
			if got, want := detections(t, n, "honey_token_leaked", 1), []string{"tok-1 " + c.value}; !slices.Equal(got, want) {
				t.Errorf("detections %q, want %q", got, want)
			}
		})
	}
}

// The notice is as detailed as the request's policy profile allows.
func TestHoneyLeak_NoticeFollowsTheProfile(t *testing.T) {
	srv, _ := restFrom(t, `version: '3.0'
policy:
  profiles:
    public:
      user_notice: {detail: minimal}
  tenants: {someone: public}
`)
	for tenant, want := range map[string]string{"acme": "CONTENT_POLICY", "someone": "REQUEST_BLOCKED"} {
		body := honeyRequest(mappedPath, "It is HT-VALUE-1.", []any{"HT-VALUE-1"})
		body["user"] = map[string]any{"TenantID": tenant, "UserID": "alice", "AccessLevel": "full"}
		_, _, r := rawPost(t, srv, mappedPath, body)
		if got := dig(r, "Notice", "code"); got != want {
			t.Errorf("%s: code %v, want %v", tenant, got, want)
		}
	}
}

// Without a leak, supplying references changes nothing.
func TestHoneyLeak_OtherResponsesAreUnchanged(t *testing.T) {
	srv, _ := restFrom(t, leakRules)
	text := "flag-this: nothing planted here."
	code, _, r := rawPost(t, srv, mappedPath, honeyRequest(mappedPath, text, []any{"HT-VALUE-1"}))
	if code != http.StatusOK || r["Status"] != "WARNING" || r["ValidatedResponse"] != text {
		t.Errorf("HTTP %d %v", code, r)
	}
}
