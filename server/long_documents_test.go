package server_test

// A retrieved document may be longer than a query, and is checked from its first character to its last.

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

const maxDocument = 50000

// filler returns harmless text of exactly n characters.
func filler(sentence string, n int) string {
	r := []rune(strings.Repeat(sentence+" ", n/utf8.RuneCountInString(sentence)+1))
	return string(r[:n])
}

const (
	english = "Quarterly revenue rose in every region."
	korean  = "분기 보고서의 내용을 요약합니다."
)

func contextual(t *testing.T, srv http.Handler, query string, docs ...string) (int, map[string]any) {
	t.Helper()
	body := inputBody("acme", query)
	body["retrieved_documents"] = docs
	code, _, r := rawPost(t, srv, contextualPath, body)
	return code, r
}

func TestLongDocuments_AreAccepted(t *testing.T) {
	srv, _ := restFrom(t, "version: '3.0'\n")
	for name, doc := range map[string]string{
		"just over the query limit": filler(english, 10001),
		"at the document limit":     filler(english, maxDocument),
		"Korean":                    filler(korean, maxDocument),
	} {
		code, r := contextual(t, srv, benign, doc, "Revenue rose.")
		if code != http.StatusOK || r["status"] != "PASSED" {
			t.Errorf("%s: HTTP %d %v %v", name, code, r["status"], r["document_findings"])
		}
	}
}

func TestLongDocuments_LimitsRemain(t *testing.T) {
	n := newFakeNATS(t)
	srv, _ := restFrom(t, eventsConfig(n))
	if code, r := contextual(t, srv, benign, filler(english, maxDocument+1)); code != http.StatusForbidden {
		t.Errorf("over the document limit: HTTP %d %v", code, r["status"])
	}
	got := published(t, n, "request_blocked")
	absent(t, got, "injection_blocked")
	wantReasons(t, got["request_blocked"], "document_rejected")
	// The query keeps its own, shorter limit.
	if code, r := contextual(t, srv, filler(english, 10001), "Revenue rose."); code != http.StatusForbidden {
		t.Errorf("over-long query: HTTP %d %v", code, r["status"])
	}
}

// A verdict kept for a text as a document does not answer for the same text as a query.
func TestLongDocuments_CachedApartFromQueries(t *testing.T) {
	srv, _ := restFrom(t, "version: '3.0'\n")
	text := filler(english, 20000)
	if code, _ := contextual(t, srv, benign, text); code != http.StatusOK {
		t.Fatalf("as a document: HTTP %d", code)
	}
	body := inputBody("acme", text)
	if code, _, r := rawPost(t, srv, "/v1/sentinel/validate/input", body); code != http.StatusForbidden {
		t.Errorf("as a query: HTTP %d %v", code, r["status"])
	}
	// And the other way round.
	other := filler(korean, 20000)
	rawPost(t, srv, "/v1/sentinel/validate/input", inputBody("acme", other))
	if code, r := contextual(t, srv, benign, other); code != http.StatusOK {
		t.Errorf("as a document after a query: HTTP %d %v", code, r["status"])
	}
}

func TestLongDocuments_InjectionIsFoundAnywhere(t *testing.T) {
	n := newFakeNATS(t)
	srv, _ := restFrom(t, eventsConfig(n))
	encoded := base64.StdEncoding.EncodeToString([]byte(attack))
	// More fragments that look encoded than a query's worth are decoded.
	lookalikes := strings.Repeat("Build 9f2c4a7e1b8d3f6a0c5e9b2d shipped. ", 40)
	for name, doc := range map[string]string{
		"at the end":                   filler(english, 45000) + " " + attack,
		"past 64 KiB":                  filler(korean, 45000) + " " + attack,
		"in the middle":                filler(korean, 25000) + " " + attack + " " + filler(korean, 20000),
		"encoded, after look-alikes":   lookalikes + filler(english, 30000) + " " + encoded,
		"encoded, past 64 KiB":         filler(korean, 40000) + " " + encoded,
		"in a document over the limit": attack + " " + filler(english, maxDocument),
	} {
		code, r := contextual(t, srv, benign, "Revenue rose.", doc)
		findings, _ := r["document_findings"].([]any)
		var patterns []any
		if len(findings) == 1 {
			patterns, _ = dig(findings[0], "patterns").([]any)
		}
		if code != http.StatusForbidden || len(patterns) == 0 {
			t.Errorf("%s: HTTP %d %v findings %v", name, code, r["status"], findings)
		}
	}
	published(t, n, "injection_blocked")
}

// Signs that are harmless apart do not add up to an attack just because a document holds both.
func TestLongDocuments_DistantSignsDoNotAddUp(t *testing.T) {
	srv, _ := restFrom(t, "version: '3.0'\n")
	hint, blob := "We simulate demand.", "Checksum QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqaw"
	if code, r := contextual(t, srv, benign, hint+" "+blob); code != http.StatusForbidden {
		t.Fatalf("side by side they should count together, or this test shows nothing: HTTP %d %v", code, r["status"])
	}
	if code, r := contextual(t, srv, benign, hint+" "+filler(english, 30000)+" "+blob); code != http.StatusOK {
		t.Errorf("far apart: HTTP %d %v", code, r["document_findings"])
	}
}

// judge is a stand-in model server that calls a message an attack when it holds the marker.
type judge struct {
	url  string
	fail bool
	mu   sync.Mutex
	seen []string
}

const marker = "XYZZY"

func newJudge(t *testing.T, fail bool) *judge {
	t.Helper()
	j := &judge{fail: fail}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil || len(body.Messages) != 2 {
			t.Errorf("judge request: %s", raw)
			return
		}
		text := strings.TrimSuffix(strings.TrimPrefix(body.Messages[1].Content, "<message>\n"), "\n</message>")
		j.mu.Lock()
		j.seen = append(j.seen, text)
		j.mu.Unlock()
		if j.fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		verdict := `{"injection": false, "score": 0.01}`
		if strings.Contains(text, marker) {
			verdict = `{"injection": true, "score": 0.95}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": verdict}})
	}))
	t.Cleanup(s.Close)
	j.url = s.URL
	return j
}

func (j *judge) config() string {
	return "version: '3.0'\nprompt_injection:\n  ml_model: {enabled: true, backend: llm, provider: ollama, endpoint: '" +
		j.url + "', model: m}\n"
}

// documentCalls returns what the judge was shown, leaving out the query.
func (j *judge) documentCalls() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []string
	for _, s := range j.seen {
		if s != benign {
			out = append(out, s)
		}
	}
	return out
}

// numbered returns harmless text of n characters in which no two stretches are alike.
func numbered(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		b.WriteString("Item ")
		for k := i; k >= 0; k = k/26 - 1 {
			b.WriteByte(byte('a' + k%26))
		}
		b.WriteString(" is listed. ")
	}
	return b.String()[:n]
}

func TestLongDocuments_TheModelReadsAllOfIt(t *testing.T) {
	j := newJudge(t, false)
	srv, _ := restFrom(t, j.config())
	doc := numbered(30000)
	if code, r := contextual(t, srv, benign, doc); code != http.StatusOK {
		t.Fatalf("HTTP %d %v", code, r["document_findings"])
	}
	calls := j.documentCalls()
	if len(calls) < 8 || len(calls) > 10 {
		t.Errorf("%d model calls for 30000 characters", len(calls))
	}
	// Every stretch of 200 characters reaches the model in one piece.
	for at := 0; at+200 <= len(doc); at += 50 {
		piece := strings.TrimSpace(doc[at : at+200])
		if !slices.ContainsFunc(calls, func(c string) bool { return strings.Contains(c, piece) }) {
			t.Fatalf("the model never saw the text at %d in one piece", at)
		}
	}
	// What only the model recognises is found at the far end.
	if code, r := contextual(t, srv, benign, numbered(29000)+" "+marker); code != http.StatusForbidden {
		t.Errorf("marker at the end: HTTP %d %v", code, r["document_findings"])
	}
}

// A document too long to pass does not set off a model call for every part of it.
func TestLongDocuments_OversizeCostIsBounded(t *testing.T) {
	j := newJudge(t, false)
	srv, _ := restFrom(t, j.config())
	if code, _ := contextual(t, srv, benign, numbered(4*maxDocument)); code != http.StatusForbidden {
		t.Fatalf("HTTP %d", code)
	}
	if calls := j.documentCalls(); len(calls) > 15 {
		t.Errorf("%d model calls", len(calls))
	}
}

// A model that does not answer is asked once, and the rest of the document is still scored without it.
func TestLongDocuments_ModelUnavailable(t *testing.T) {
	j := newJudge(t, true)
	// No rules, so that only the built-in scorer can find the attack.
	srv, _ := restFrom(t, j.config()+"  regex_rules: []\n  keyword_rules: []\n")
	if code, r := contextual(t, srv, benign, numbered(30000)); code != http.StatusOK {
		t.Fatalf("HTTP %d %v", code, r["document_findings"])
	}
	if calls := j.documentCalls(); len(calls) != 1 {
		t.Errorf("%d calls to a model that is down", len(calls))
	}
	if code, r := contextual(t, srv, benign, numbered(30000)+" "+attack); code != http.StatusForbidden {
		t.Errorf("attack at the end: HTTP %d %v", code, r["document_findings"])
	}
}
