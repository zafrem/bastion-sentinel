package engine

// The industry filters run here, so that every way of asking for an input check applies them.

import (
	"context"
	"log/slog"
	"time"

	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/industry"
	"github.com/zafrem/bastion-sentinel/types"
)

func buildIndustryRegistry(cfg *config.Config) *industry.Registry {
	reg := industry.NewRegistry()
	if !cfg.Industry.Enabled {
		return reg
	}
	for _, fc := range cfg.Industry.Filters {
		if fc.Mode == "async" {
			continue
		}
		if fc.Builtin != "" {
			f := industry.NewBuiltinWithOverrides(fc.Builtin, fc.ActionOnMatch, fc.Patterns, fc.Keywords)
			if f != nil {
				reg.RegisterFilter(f)
			}
		}
		// PluginPath support (future: use plugin.Open)
	}
	for tenantID, tc := range cfg.Industry.TenantOverrides {
		reg.SetTenantFilters(tenantID, tc.Filters)
	}
	return reg
}

// applyIndustry runs the tenant's industry filters, in order of priority, on a query that passed the core checks.
// A block ends the run. A redaction replaces the query the caller is to pass on, which is what later filters see.
func (e *Engine) applyIndustry(req types.ValidateRequest, resp *types.ValidateResponse, noticeDetail string) {
	start := time.Now()
	tenant, user := req.Metadata["tenant_id"], req.Metadata["user_id"]
	for _, f := range e.industry.FiltersForTenant(tenant) {
		d, err := f.Filter(context.Background(), industry.FilterRequest{
			Text: resp.ExtractedData.CleanedQuery, TenantID: tenant, UserID: user, Metadata: req.Metadata,
		})
		if err != nil {
			slog.Warn("industry filter error", "filter_id", f.ID(), "err", err)
			continue
		}
		// A filter that found nothing allows the query and leaves the action at its zero value, "block".
		if d.Allowed && d.Action == industry.FilterBlock {
			continue
		}
		// A scoped exception can exempt one industry filter for this tenant.
		if id, ok := allowed("sentinel.industry:"+f.ID(), tenant, user); ok {
			resp.ExceptionsApplied = append(resp.ExceptionsApplied, id)
			continue
		}
		finding := types.IndustryFinding{FilterID: f.ID(), Reason: d.Reason}
		switch d.Action {
		case industry.FilterRedact:
			finding.Action = types.IndustryRedacted
			resp.ExtractedData.CleanedQuery = d.Modified
		case industry.FilterFlag:
			finding.Action = types.IndustryFlagged
		default:
			finding.Action = types.IndustryBlocked
			resp.Status = types.StatusBlocked
			resp.Notice = types.NewNotice(noticeDetail, types.NoticeBlocked, types.CodeIndustryPolicy, req.RequestID, 0)
		}
		resp.Industry = append(resp.Industry, finding)
		if finding.Action == types.IndustryBlocked {
			break
		}
	}
	resp.ProcessingTimeMs += float64(time.Since(start).Microseconds()) / 1000.0
}
