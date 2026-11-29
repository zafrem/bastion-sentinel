package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/zafrem/bastion-sentinel/types"
)

// honeyTokenRef is a decoy value to look for in a query or a response. A caller that knows which honey-token it
// belongs to, such as an orchestrator that got it from Vault, names the token, so that a detection can be counted
// against it. In JSON a reference is either the value alone or {"token_id": "...", "value": "..."}.
type honeyTokenRef struct {
	TokenID string `json:"token_id"`
	Value   string `json:"value"`
}

// UnmarshalJSON refuses an object that could not be looked for, or whose token would silently go unnamed.
func (r *honeyTokenRef) UnmarshalJSON(raw []byte) error {
	if bytes.HasPrefix(raw, []byte(`"`)) {
		return json.Unmarshal(raw, &r.Value)
	}
	type object honeyTokenRef // without this method
	var o object
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return fmt.Errorf("honey_token_refs: %w", err)
	}
	if o.Value == "" {
		return errors.New(`honey_token_refs: an entry needs a "value"`)
	}
	*r = honeyTokenRef(o)
	return nil
}

// withhold blocks a response that leaked a honey-token, whatever the checks made of it, and takes the answer out of
// the reply, including what the checks quote from it. The reply reads like any content policy block, so that it does
// not tell the end user that a decoy was touched.
func withhold(resp *types.OutputValidateResponse, notice *types.UserNotice) {
	resp.Status = types.OutputStatusBlocked
	resp.ValidatedResponse = "This response has been blocked due to content policy violations."
	resp.Notice = notice
	resp.Modifications = nil
	for _, findings := range [][]types.PIIIncident{resp.Checks.PIICheck.Incidents, resp.Checks.PIICheck.Reported} {
		for i := range findings {
			findings[i].OriginalValue = ""
		}
	}
	resp.Checks.HallucinationCheck.UngroundedClaims = nil
}

// detectedRefs returns the references to report: those whose value appears in text, one for each named token
// however many of its values appear.
func detectedRefs(text string, refs []honeyTokenRef) []honeyTokenRef {
	var found []honeyTokenRef
	reported := map[string]bool{}
	for _, r := range refs {
		if r.Value == "" || reported[r.TokenID] || !strings.Contains(text, r.Value) {
			continue
		}
		if r.TokenID != "" {
			reported[r.TokenID] = true
		}
		found = append(found, r)
	}
	return found
}
