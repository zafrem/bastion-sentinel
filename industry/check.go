package industry

import (
	"fmt"
	"regexp"
	"strings"
)

// Check reports why a built-in filter cannot be set up as asked. The constructors skip what they cannot use, which
// leaves a filter that does less than its configuration says, or nothing, so a configuration is checked first.
func Check(builtinName string, patterns, keywords []string) error {
	switch builtinName {
	case "hipaa", "gdpr", "pci":
		if len(keywords) > 0 {
			return fmt.Errorf("%s takes patterns, not keywords", builtinName)
		}
		for i, p := range patterns {
			if p == "" {
				return fmt.Errorf("pattern %d is empty", i+1)
			}
			if _, err := regexp.Compile(p); err != nil {
				return fmt.Errorf("pattern %d: %w", i+1, err)
			}
		}
	case "itar":
		if len(patterns) > 0 {
			return fmt.Errorf("itar takes keywords, not patterns")
		}
		for i, kw := range keywords {
			if strings.TrimSpace(kw) == "" {
				return fmt.Errorf("keyword %d is empty", i+1)
			}
		}
	default:
		return fmt.Errorf("no built-in filter is named %q (built-ins: gdpr, hipaa, itar, pci)", builtinName)
	}
	return nil
}
