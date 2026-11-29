package engine

// The industry filters run here, so that every way of asking for an input check applies them.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/industry"
	"github.com/zafrem/bastion-sentinel/types"
)

// buildIndustryRegistry sets up the configured filters. It refuses a filter that would not work as written, and a
// tenant list that would, without saying so, leave the tenant with fewer filters than it asks for.
func buildIndustryRegistry(cfg *config.Config) (*industry.Registry, error) {
	reg := industry.NewRegistry()
	if !cfg.Industry.Enabled {
		return reg, nil
	}
	// known holds the names a tenant list may use.
	known := map[string]bool{}
	for i, fc := range cfg.Industry.Filters {
		if fc.Mode == "async" {
			// Listing an audit-only filter is allowed, though none does anything yet.
			known[fc.ID], known[fc.Builtin] = true, true
			continue
		}
		// PluginPath support (future: use plugin.Open)
		if fc.PluginPath != "" {
			return nil, fmt.Errorf("industry.filters[%d]: plugins are not supported, so this filter would do nothing", i)
		}
		if err := industry.Check(fc.Builtin, fc.Patterns, fc.Keywords); err != nil {
			return nil, fmt.Errorf("industry.filters[%d]: %w", i, err)
		}
		f := industry.NewBuiltinWithOverrides(fc.Builtin, fc.ActionOnMatch, fc.Patterns, fc.Keywords)
		reg.RegisterFilterAs(fc.ID, f)
		known[fc.ID], known[f.ID()] = true, true
	}
	delete(known, "") // an entry without an id or a builtin has no such name
	for _, tenantID := range slices.Sorted(maps.Keys(cfg.Industry.TenantOverrides)) {
		names := cfg.Industry.TenantOverrides[tenantID].Filters
		where := "industry.tenant_overrides." + tenantID
		// "filters: []" gives a tenant none. A missing or misspelt key reads as nil, which is not taken to mean that.
		if names == nil {
			return nil, fmt.Errorf("%s: list its filters, or write \"filters: []\" to give it none", where)
		}
		for _, name := range names {
			if !known[name] {
				return nil, fmt.Errorf("%s: no filter is named %q (names: %s)", where, name,
					strings.Join(slices.Sorted(maps.Keys(known)), ", "))
			}
		}
		reg.SetTenantFilters(tenantID, names)
	}
	return reg, nil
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
