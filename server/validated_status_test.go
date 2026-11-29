package server_test

// input_validated is the record of an input check, so it says how the check ended.

import (
	"context"
	"testing"
)

// validated waits for the input_validated event and checks what it says happened.
func validated(t *testing.T, n *fakeNATS, status string) {
	t.Helper()
	ev := published(t, n, "input_validated")["input_validated"]
	if ev == nil {
		return // already reported
	}
	action := ""
	if status == "blocked" {
		action = "request_blocked"
	}
	got, _ := ev["action_taken"].(string)
	// Blocks raise their own alarm; this record of the request stays informational.
	if ev["status"] != status || got != action || ev["severity"] != "info" {
		t.Errorf("status %v action %q severity %v, want %q, %q and info", ev["status"], got, ev["severity"], status, action)
	}
}

func TestInputValidated_REST(t *testing.T) {
	for _, path := range []string{"/v1/sentinel/validate/input", contextualPath} {
		for name, c := range map[string]struct {
			body   map[string]any
			status string
		}{
			"clean":            {inputBody("acme", benign), "passed"},
			"injection":        {inputBody("acme", attack), "blocked"},
			"missing metadata": {without(inputBody("acme", benign), "context_id"), "blocked"},
		} {
			t.Run(path+"/"+name, func(t *testing.T) {
				n := newFakeNATS(t)
				srv, _ := restFrom(t, eventsConfig(n))
				post(t, srv, path, c.body)
				validated(t, n, c.status)
			})
		}
	}
}

// The query itself passes, but the request is blocked for what came with it.
func TestInputValidated_BlockedByWhatCameWithTheQuery(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"an injected document":    {"retrieved_documents": []string{attack}},
		"a honey-token reference": {"honey_token_refs": []string{benign}},
	} {
		t.Run(name, func(t *testing.T) {
			n := newFakeNATS(t)
			srv, _ := restFrom(t, eventsConfig(n))
			body := inputBody("acme", benign)
			for k, v := range extra {
				body[k] = v
			}
			post(t, srv, contextualPath, body)
			validated(t, n, "blocked")
		})
	}
}

func TestInputValidated_GRPC(t *testing.T) {
	for query, status := range map[string]string{benign: "passed", attack: "blocked"} {
		t.Run("unary/"+status, func(t *testing.T) {
			n := newFakeNATS(t)
			g := grpcFrom(t, eventsConfig(n))
			if _, err := g.Validate(context.Background(), protoReq("acme", query)); err != nil {
				t.Fatal(err)
			}
			validated(t, n, status)
		})
		t.Run("stream/"+status, func(t *testing.T) {
			n := newFakeNATS(t)
			st := &outStream{}
			st.in = append(st.in, protoReq("acme", query))
			_ = grpcFrom(t, eventsConfig(n)).ValidateInputStream(st) // returns io.EOF when the client finishes
			validated(t, n, status)
		})
	}
}
