package server

// However a check is asked for (one request, a stream message or an item of a batch), it is recorded the same way.

import (
	"context"

	"github.com/zafrem/bastion-sentinel/hooks"
	"github.com/zafrem/bastion-sentinel/types"
)

// recordInput sends the events and hooks of one input check, given its response and the verdict on everything the
// request carried. mode names the path that ran it.
func recordInput(ctx context.Context, pub *EventPublisher, hm *hooks.Manager, tc TraceContext, mode string,
	resp types.ValidateResponse, v inputVerdict) {
	fire := func(eventType hooks.EventType, data map[string]interface{}) {
		hm.Fire(hooks.Event{
			Type: eventType, RequestID: tc.RequestID, TenantID: tc.TenantID, Profile: resp.Profile,
			TraceID: tc.TraceID, SpanID: tc.SpanID, Data: data, Ctx: ctx,
		})
	}
	for _, ev := range v.events(tc) {
		pub.Publish(ev)
		data := map[string]interface{}{"score": resp.PromptCheck.RiskScore}
		if id, ok := ev.Data["filter_id"]; ok {
			data["filter_id"], data["reason"] = id, ev.Data["reason"]
		}
		fire(hooks.EventType(ev.EventType), data)
	}
	pub.Publish(EventInputValidated(tc, resp.Status, resp.PromptCheck.RiskScore, mode))
	if len(resp.ExceptionsApplied) > 0 {
		pub.Publish(EventExceptionApplied(tc, resp.ExceptionsApplied))
	}
	pub.Publish(EventPipelineRoutingDecided(tc, mode, "input_validated"))
	fire(hooks.EventInputValidated, map[string]interface{}{"score": resp.PromptCheck.RiskScore, "status": string(resp.Status)})
}

// recordOutput sends the events of one output check.
func recordOutput(pub *EventPublisher, tc TraceContext, resp types.OutputValidateResponse) {
	action := ""
	if resp.Checks.PIICheck.RedactionsApplied > 0 {
		piiTypes := make([]string, 0, len(resp.Checks.PIICheck.Incidents))
		for _, f := range resp.Checks.PIICheck.Incidents {
			piiTypes = append(piiTypes, f.PIIType)
		}
		pub.Publish(EventPIIPrevented(tc, piiTypes, resp.Checks.PIICheck.RedactionsApplied))
		action = "pii_redacted"
	}
	pub.Publish(EventOutputValidated(tc, string(resp.Status), action))
	if len(resp.ExceptionsApplied) > 0 {
		pub.Publish(EventExceptionApplied(tc, resp.ExceptionsApplied))
	}
}
