package types

// What an industry filter did about a query.
const (
	IndustryBlocked  = "blocked"
	IndustryRedacted = "redacted"
	IndustryFlagged  = "flagged"
)

// IndustryFinding reports one industry filter's action on a query.
type IndustryFinding struct {
	FilterID string `json:"filter_id"`
	Action   string `json:"action"`
	Reason   string `json:"reason"`
}

// IndustryBlock returns the industry filter's finding that blocked the request, if one did.
func (r ValidateResponse) IndustryBlock() (IndustryFinding, bool) {
	for _, f := range r.Industry {
		if f.Action == IndustryBlocked {
			return f, true
		}
	}
	return IndustryFinding{}, false
}
