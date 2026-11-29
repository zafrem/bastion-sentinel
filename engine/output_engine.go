package engine

import (
	"fmt"
	"time"

	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/types"
	"github.com/zafrem/bastion-sentinel/validators/output"
)

// OutputEngine orchestrates all Sentinel-OUT validators (PII re-emergence,
// hallucination, content filter, permission boundary, format).
type OutputEngine struct {
	byProfile map[string]*outputEngine // "" is the base configuration
	tenants   map[string]string
	def       string
}

// outputEngine is the validators of one profile.
type outputEngine struct {
	pii          *output.PIIDetector
	halluc       *output.HallucinationDetector
	content      *output.ContentFilter
	permission   *output.PermissionChecker
	format       *output.FormatValidator
	cfg          config.OutputValidationConfig
	noticeDetail string
}

// NewOutputEngine builds an OutputEngine from the supplied configuration.
// Returns an error if any compiled regex pattern is invalid.
func NewOutputEngine(cfg *config.Config) (*OutputEngine, error) {
	if err := cfg.CheckPolicy(); err != nil {
		return nil, err
	}
	e := &OutputEngine{byProfile: map[string]*outputEngine{}, tenants: cfg.Policy.Tenants, def: cfg.Policy.DefaultProfile}
	for _, name := range append([]string{""}, cfg.ProfileNames()...) {
		pc, err := cfg.ProfileConfig(name)
		if err != nil {
			return nil, err
		}
		oe, err := newOutputEngine(pc)
		if err != nil {
			if name != "" {
				return nil, fmt.Errorf("profile %q: %w", name, err)
			}
			return nil, err
		}
		e.byProfile[name] = oe
	}
	return e, nil
}

func newOutputEngine(cfg *config.Config) (*outputEngine, error) {
	pii, err := output.NewPIIDetector(cfg.OutputValidation.PIIReemergence)
	if err != nil {
		return nil, err
	}
	content, err := output.NewContentFilter(cfg.OutputValidation.ContentFilter)
	if err != nil {
		return nil, err
	}
	return &outputEngine{
		pii:          pii,
		halluc:       output.NewHallucinationDetector(cfg.OutputValidation.Hallucination),
		content:      content,
		permission:   output.NewPermissionChecker(cfg.OutputValidation.PermissionCheck),
		format:       output.NewFormatValidator(cfg.OutputValidation.Format),
		cfg:          cfg.OutputValidation,
		noticeDetail: cfg.UserNotice.Detail,
	}, nil
}

// Validate runs all enabled checks against the LLM response in req and returns
// a sanitized (or blocked) OutputValidateResponse.
// Validate holds the response to the profile the request's tenant maps to and says which one.
func (e *OutputEngine) Validate(req types.OutputValidateRequest) types.OutputValidateResponse {
	profile := e.def
	if p, ok := e.tenants[req.User.TenantID]; ok {
		profile = p
	}
	resp := e.byProfile[profile].Validate(req)
	resp.Profile = profile
	return resp
}

// BlockedNotice is the end-user notice for a block decided outside the engine, as detailed as the profile allows.
func (e *OutputEngine) BlockedNotice(profile, code, referenceID string) *types.UserNotice {
	return types.NewNotice(e.byProfile[profile].noticeDetail, types.NoticeBlocked, code, referenceID, 0)
}

func (e *outputEngine) Validate(req types.OutputValidateRequest) types.OutputValidateResponse {
	start := time.Now()

	// With output validation switched off, the response is returned as it is and every check says so.
	if !e.cfg.Enabled {
		return types.OutputValidateResponse{
			RequestID:         req.RequestID,
			Status:            types.OutputStatusPassed,
			ValidatedResponse: req.LLMResponse,
			Checks: types.OutputValidationResults{
				PIICheck:           types.PIICheckResult{Status: "SKIPPED"},
				HallucinationCheck: types.HallucinationCheckResult{Status: "SKIPPED"},
				ContentCheck:       types.ContentCheckResult{Status: "SKIPPED"},
				PermissionCheck:    types.PermissionCheckResult{Status: "SKIPPED"},
				FormatCheck:        types.FormatCheckResult{Status: "SKIPPED"},
			},
			ProcessingTimeMs: msElapsed(start),
		}
	}

	opts := normaliseOptions(req.Options)

	// ── Format check (always runs; reject immediately on failure) ──────────────
	formatResult := e.format.Check(req.LLMResponse)
	if formatResult.Status == "FAILED" {
		return types.OutputValidateResponse{
			RequestID:         req.RequestID,
			Status:            types.OutputStatusBlocked,
			ValidatedResponse: "Response rejected: format validation failed.",
			Checks:            types.OutputValidationResults{FormatCheck: formatResult},
			Notice:            types.NewNotice(e.noticeDetail, types.NoticeBlocked, types.CodeFormatInvalid, req.RequestID, 0),
			ProcessingTimeMs:  msElapsed(start),
		}
	}

	// ── PII re-emergence ───────────────────────────────────────────────────────
	var piiResult types.PIICheckResult
	if e.cfg.PIIReemergence.Enabled && opts.CheckPIIReemergence {
		piiResult = e.pii.CheckWithMappings(req.LLMResponse, req.KnownMappings)
	} else {
		piiResult = types.PIICheckResult{Status: "SKIPPED"}
	}

	// ── Hallucination ──────────────────────────────────────────────────────────
	var hallucResult types.HallucinationCheckResult
	if e.cfg.Hallucination.Enabled && opts.CheckHallucination {
		hallucResult = e.halluc.Check(req.LLMResponse, req.Retrieval.SourceDocuments)
	} else {
		hallucResult = types.HallucinationCheckResult{Status: "SKIPPED"}
	}

	// ── Content filter ─────────────────────────────────────────────────────────
	var contentResult types.ContentCheckResult
	if e.cfg.ContentFilter.Enabled && opts.CheckContent {
		contentResult = e.content.Check(req.LLMResponse)
	} else {
		contentResult = types.ContentCheckResult{Status: "SKIPPED"}
	}

	// ── Permission boundary ────────────────────────────────────────────────────
	var permResult types.PermissionCheckResult
	if e.cfg.PermissionCheck.Enabled && opts.CheckPermission {
		permResult = e.permission.Check(req.LLMResponse, req.User)
	} else {
		permResult = types.PermissionCheckResult{Status: "SKIPPED"}
	}

	// ── Exceptions ─────────────────────────────────────────────────────────────
	// A scoped, signed exemption (see package exceptions) removes the matching
	// finding before the decision is made. Exempted rules are recorded in
	// ExceptionsApplied so the Tracker log shows when one was used.
	var applied []string
	tenant, user := req.User.TenantID, req.User.UserID
	if len(piiResult.Incidents) > 0 {
		kept := piiResult.Incidents[:0:0]
		for _, inc := range piiResult.Incidents {
			// A finding is exempt only when every rule behind it is.
			if ids, ok := allExempt(inc.RuleIDs, tenant, user); ok {
				for _, id := range ids {
					applied = addUnique(applied, id)
				}
				continue
			}
			kept = append(kept, inc)
		}
		if len(kept) != len(piiResult.Incidents) {
			piiResult.Incidents = kept
			piiResult.RedactionsApplied = len(kept)
			if len(kept) == 0 {
				piiResult.Status = "PASSED"
			}
		}
	}
	if permResult.BoundaryViolated {
		if id, ok := allowed("sentinel.out.permission", tenant, user); ok {
			applied = addUnique(applied, id)
			permResult.BoundaryViolated = false
		}
	}
	if len(contentResult.Violations) > 0 && (contentResult.Status == "BLOCKED" || contentResult.Status == "WARNING") {
		all := true
		var ids []string
		for _, v := range contentResult.Violations {
			id, ok := allowed("sentinel.out.content:"+v, tenant, user)
			if !ok {
				all = false
				break
			}
			ids = append(ids, id)
		}
		// Only when every violation is exempt; a remaining one still decides.
		if all {
			for _, id := range ids {
				applied = addUnique(applied, id)
			}
			contentResult.Status = "PASSED"
		}
	}
	if hallucResult.Status == "SUSPICIOUS" || hallucResult.Status == "FAILED" {
		if id, ok := allowed("sentinel.out.grounding", tenant, user); ok {
			applied = addUnique(applied, id)
			hallucResult.Status = "PASSED"
		}
	}

	// ── Aggregate results ──────────────────────────────────────────────────────
	validatedResponse := req.LLMResponse
	var notice *types.UserNotice
	note := func(action, code string, count int) {
		notice = types.NewNotice(e.noticeDetail, action, code, req.RequestID, count)
	}
	var allMods []types.Modification
	finalStatus := types.OutputStatusPassed

	// Content block takes priority; WARNING is surfaced as-is.
	if contentResult.Status == "BLOCKED" {
		finalStatus = types.OutputStatusBlocked
		validatedResponse = "This response has been blocked due to content policy violations."
		note(types.NoticeBlocked, types.CodeContentPolicy, 0)
	} else if contentResult.Status == "WARNING" {
		finalStatus = types.OutputStatusWarning
	}

	// Permission violation: block in strict mode, sanitize otherwise.
	if permResult.BoundaryViolated && finalStatus != types.OutputStatusBlocked {
		if opts.StrictMode {
			finalStatus = types.OutputStatusBlocked
			validatedResponse = "This information requires additional permissions to view."
			note(types.NoticeBlocked, types.CodePermissionDenied, 0)
		} else {
			finalStatus = types.OutputStatusSanitized
		}
	}

	// PII: sanitize (or block in strict+critical mode).
	if piiResult.Status == "VIOLATIONS_DETECTED" && finalStatus != types.OutputStatusBlocked {
		sanitized, mods := e.pii.Sanitize(req.LLMResponse, piiResult.Incidents)
		if opts.StrictMode && e.cfg.PIIReemergence.BlockOnCritical && output.HasCritical(piiResult.Incidents) {
			finalStatus = types.OutputStatusBlocked
			validatedResponse = "This response contained sensitive information and has been blocked."
			note(types.NoticeBlocked, types.CodePIIRedacted, 0)
		} else {
			finalStatus = types.OutputStatusSanitized
			validatedResponse = sanitized
			allMods = append(allMods, mods...)
			note(types.NoticeMasked, types.CodePIIRedacted, len(mods))
		}
	}

	// Hallucination: add disclaimer or block.
	if hallucResult.Status == "SUSPICIOUS" || hallucResult.Status == "FAILED" {
		if hallucResult.Status == "FAILED" && e.cfg.Hallucination.BlockOnLowScore &&
			finalStatus == types.OutputStatusPassed {
			finalStatus = types.OutputStatusBlocked
			validatedResponse = "This response could not be verified against the provided context."
			note(types.NoticeBlocked, types.CodeNotGrounded, 0)
		} else if e.cfg.Hallucination.AddDisclaimer && finalStatus == types.OutputStatusPassed {
			disclaimer := "\n\n[Note: Some claims in this response could not be fully verified against the provided sources.]"
			validatedResponse += disclaimer
			finalStatus = types.OutputStatusWarning
			note(types.NoticeWarned, types.CodeNotGrounded, 0)
			allMods = append(allMods, types.Modification{
				Type:        "disclaimer_added",
				Replacement: disclaimer,
			})
		}
	}

	return types.OutputValidateResponse{
		RequestID:         req.RequestID,
		Status:            finalStatus,
		ValidatedResponse: validatedResponse,
		Checks: types.OutputValidationResults{
			PIICheck:           piiResult,
			HallucinationCheck: hallucResult,
			ContentCheck:       contentResult,
			PermissionCheck:    permResult,
			FormatCheck:        formatResult,
		},
		Modifications:     allMods,
		Notice:            notice,
		ExceptionsApplied: applied,
		ProcessingTimeMs:  msElapsed(start),
	}
}

// normaliseOptions converts a zero-value Options (all false) into "run everything".
func normaliseOptions(opts types.OutputValidationOptions) types.OutputValidationOptions {
	if !opts.CheckPIIReemergence && !opts.CheckHallucination &&
		!opts.CheckContent && !opts.CheckPermission {
		opts.CheckPIIReemergence = true
		opts.CheckHallucination = true
		opts.CheckContent = true
		opts.CheckPermission = true
	}
	return opts
}

func msElapsed(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
