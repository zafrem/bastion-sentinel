package industry

import "sort"

// Registry maps tenants to their configured blocking filters.
// Global filters apply to all tenants unless a tenant override is set.
type Registry struct {
	entries        []entry             // ordered by Priority ascending
	tenantOverride map[string][]string // tenantID → ordered list of filter names
}

type entry struct {
	filter IndustryFilter
	id     string // the id it was configured with, if any
}

// named reports whether a tenant list means this filter by name.
func (e entry) named(name string) bool {
	return name != "" && (name == e.id || name == e.filter.ID())
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{tenantOverride: make(map[string][]string)}
}

// RegisterFilter adds f to the global filter list and re-sorts by Priority.
func (r *Registry) RegisterFilter(f IndustryFilter) {
	r.RegisterFilterAs("", f)
}

// RegisterFilterAs adds f as RegisterFilter does. Tenant lists may name it by id as well as by f.ID().
func (r *Registry) RegisterFilterAs(id string, f IndustryFilter) {
	r.entries = append(r.entries, entry{filter: f, id: id})
	sort.SliceStable(r.entries, func(i, j int) bool {
		return r.entries[i].filter.Priority() < r.entries[j].filter.Priority()
	})
}

// SetTenantFilters limits which filters run for tenantID, naming each by its configured id or its ID().
// An empty list means the tenant has opted out of all industry filters.
func (r *Registry) SetTenantFilters(tenantID string, names []string) {
	r.tenantOverride[tenantID] = names
}

// FiltersForTenant returns the blocking filters that apply to tenantID: all of them by priority, or, with an
// override, those it names in the order it names them. A name several filters share selects them all, and no filter
// is returned twice. An empty override returns none (the tenant opted out).
func (r *Registry) FiltersForTenant(tenantID string) []IndustryFilter {
	override, hasOverride := r.tenantOverride[tenantID]
	var out []IndustryFilter
	if !hasOverride {
		for _, e := range r.entries {
			out = append(out, e.filter)
		}
		return out
	}
	chosen := make([]bool, len(r.entries))
	for _, name := range override {
		for i, e := range r.entries {
			if !chosen[i] && e.named(name) {
				chosen[i] = true
				out = append(out, e.filter)
			}
		}
	}
	return out
}
