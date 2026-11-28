package server

import (
	"slices"
	"strings"

	"github.com/zafrem/bastion-sentinel/types"
)

// suspicionScore is the injection score above which a request is flagged although no injection blocked it.
const suspicionScore = 0.3

// The reasons a request_blocked event gives.
const (
	reasonMetadataInvalid  = "metadata_invalid"       // the request's metadata or size broke a rule
	reasonDocumentRejected = "document_rejected"      // a retrieved document broke a rule other than injection
	reasonHoneyToken       = "honey_token_referenced" // the query named a planted honey-token
)

// inputVerdict is what input validation found, sorted by cause. injection_blocked is a security alarm, so it is
// reported only when an injection caused the block; other blocks are reported as request_blocked.
type inputVerdict struct {
	blocked   bool
	injection bool                    // an injection blocked the query or a document
	prompt    types.PromptCheckResult // the highest-scoring check among the query and any documents
	metadata  types.MetadataCheckResult
	reasons   []string // causes other than injection
}

func newVerdict(query types.ValidateResponse) inputVerdict {
	v := inputVerdict{
		blocked:   query.Status == types.StatusBlocked,
		injection: query.PromptCheck.Status == types.StatusBlocked,
		prompt:    query.PromptCheck,
		metadata:  query.MetadataCheck,
	}
	if query.MetadataCheck.Status == types.StatusBlocked {
		v.reasons = []string{reasonMetadataInvalid}
	}
	return v
}

// addDocument takes into account a retrieved document scanned along with the query.
func (v *inputVerdict) addDocument(doc types.ValidateResponse) {
	if doc.PromptCheck.RiskScore > v.prompt.RiskScore {
		v.prompt = doc.PromptCheck
	}
	switch {
	case doc.Status != types.StatusBlocked:
	case doc.PromptCheck.Status == types.StatusBlocked:
		v.blocked, v.injection = true, true
	case v.metadata.Status == types.StatusBlocked:
		v.blocked = true // documents share the query's metadata, whose fault is already recorded
	default:
		v.block(reasonDocumentRejected)
	}
}

// block records a cause other than injection.
func (v *inputVerdict) block(reason string) {
	v.blocked = true
	if !slices.Contains(v.reasons, reason) {
		v.reasons = append(v.reasons, reason)
	}
}

// events returns the security events the verdict calls for; there are none for a clean request.
func (v inputVerdict) events(tc TraceContext) []SentinelEvent {
	if v.injection {
		return []SentinelEvent{EventInjectionBlocked(tc, v.prompt.RiskScore, strings.Join(v.prompt.MatchedPatterns, ","))}
	}
	var out []SentinelEvent
	if v.prompt.RiskScore > suspicionScore {
		out = append(out, EventInjectionDetected(tc, v.prompt.RiskScore, v.prompt.MatchedPatterns))
	}
	if v.blocked {
		out = append(out, EventRequestBlocked(tc, v.reasons, v.metadata.MissingFields, v.metadata.FormatErrors))
	}
	return out
}
