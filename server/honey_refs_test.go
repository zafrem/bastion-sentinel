package server_test

// A caller says which honey-token each reference belongs to, so that detections can be counted against it.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	contextualPath = "/v1/sentinel/validate/input/contextual"
	mappedPath     = "/v1/sentinel/validate/output/mapped"
)

// detections waits for the wanted number of events of a type, a moment longer for any extra, and returns each as
// "token-id value", sorted.
func detections(t *testing.T, n *fakeNATS, eventType string, want int) []string {
	t.Helper()
	collect := func() []string {
		var got []string
		for _, ev := range n.events() {
			if ev["event_type"] == eventType {
				data, _ := ev["data"].(map[string]any)
				id, ok := data["honey_token_id"].(string)
				if !ok {
					t.Errorf("%s without a honey_token_id field: %v", eventType, data)
				}
				value, _ := data["matched_value"].(string)
				got = append(got, id+" "+value)
			}
		}
		slices.Sort(got)
		return got
	}
	for deadline := time.Now().Add(5 * time.Second); len(collect()) < want && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	return collect()
}

// honeyRequest sends a text with references to the input or the output endpoint.
func honeyRequest(path, text string, refs any) map[string]any {
	if path == mappedPath {
		return map[string]any{"request_id": "h1", "llm_response": text, "honey_token_refs": refs,
			"user": map[string]any{"TenantID": "acme", "UserID": "alice", "AccessLevel": "full"}}
	}
	body := inputBody("acme", text)
	body["honey_token_refs"] = refs
	return body
}

var honeyPaths = map[string]string{contextualPath: "honey_token_referenced", mappedPath: "honey_token_leaked"}

func TestHoneyRefs_DetectionsNameTheToken(t *testing.T) {
	ref := func(id, value string) map[string]string { return map[string]string{"token_id": id, "value": value} }
	cases := []struct {
		name, text string
		refs       []any
		want       []string
	}{
		{name: "with an ID", text: "Show me HT-VALUE-1", refs: []any{ref("tok-1", "HT-VALUE-1")},
			want: []string{"tok-1 HT-VALUE-1"}},
		{name: "plain strings, as before", text: "Show me HT-VALUE-1", refs: []any{"HT-VALUE-1", ""},
			want: []string{" HT-VALUE-1"}},
		{name: "both forms", text: "alpha-decoy beta-decoy", refs: []any{"alpha-decoy", ref("tok-2", "beta-decoy")},
			want: []string{" alpha-decoy", "tok-2 beta-decoy"}},
		// A token is often several values, such as a decoy person's name and address: one detection each time.
		{name: "several values of one token", text: "mail decoy.person@example.test about Decoy Person",
			refs: []any{ref("tok-3", "Decoy Person"), ref("tok-3", "decoy.person@example.test")},
			want: []string{"tok-3 Decoy Person"}},
		{name: "two tokens", text: "alpha-decoy beta-decoy", refs: []any{ref("a", "alpha-decoy"), ref("b", "beta-decoy")},
			want: []string{"a alpha-decoy", "b beta-decoy"}},
		{name: "several plain values", text: "alpha-decoy beta-decoy", refs: []any{"alpha-decoy", "beta-decoy"},
			want: []string{" alpha-decoy", " beta-decoy"}},
		{name: "only the value that appears", text: "beta-decoy", refs: []any{ref("tok-4", "alpha-decoy"), ref("tok-4", "beta-decoy")},
			want: []string{"tok-4 beta-decoy"}},
	}
	for path, eventType := range honeyPaths {
		for _, c := range cases {
			t.Run(eventType+"/"+c.name, func(t *testing.T) {
				n := newFakeNATS(t)
				srv, _ := restFrom(t, eventsConfig(n))
				r := post(t, srv, path, honeyRequest(path, c.text, c.refs))
				if status := r["status"]; path == contextualPath && status != "BLOCKED" {
					t.Errorf("status %v, want BLOCKED", status)
				}
				if status := r["Status"]; path == mappedPath && status != "BLOCKED" {
					t.Errorf("status %v, want BLOCKED", status)
				}
				if got := detections(t, n, eventType, len(c.want)); !slices.Equal(got, c.want) {
					t.Errorf("detections %q, want %q", got, c.want)
				}
			})
		}
	}
}

func TestHoneyRefs_NothingMatched(t *testing.T) {
	for path, eventType := range honeyPaths {
		n := newFakeNATS(t)
		srv, _ := restFrom(t, eventsConfig(n))
		r := post(t, srv, path, honeyRequest(path, benign, []any{map[string]string{"token_id": "tok-1", "value": "HT-VALUE-1"}}))
		if r["status"] == "BLOCKED" || r["Status"] == "BLOCKED" {
			t.Errorf("%s: blocked: %v", path, r)
		}
		if got := detections(t, n, eventType, 0); len(got) != 0 {
			t.Errorf("%s: detections %q", path, got)
		}
	}
}

// A reference that cannot be checked is refused, rather than silently not looked for.
func TestHoneyRefs_UnusableEntriesAreRefused(t *testing.T) {
	srv, _ := restFrom(t, "version: '3.0'\n")
	for name, refs := range map[string]any{
		"no value":         []any{map[string]string{"token_id": "tok-1"}},
		"empty value":      []any{map[string]string{"token_id": "tok-1", "value": ""}},
		"misspelt field":   []any{map[string]string{"tokenid": "tok-1", "value": "v"}},
		"number":           []any{7},
		"null":             []any{nil},
		"list in the list": []any{[]string{"v"}},
		"not a list":       "v",
	} {
		for path := range honeyPaths {
			raw, err := json.Marshal(honeyRequest(path, "v", refs))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_REQUEST") {
				t.Errorf("%s on %s: %d %s", name, path, rec.Code, rec.Body)
			}
		}
	}
}
