package protocol

import (
	"fmt"
	"regexp"
	"strings"
)

var actionNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// IsSysAction returns true for built-in system actions (sys.*) that are implicitly allowed by default.
func IsSysAction(action string) bool {
	return strings.HasPrefix(strings.TrimSpace(action), "sys.")
}

// ValidateActionName validates that action is a well-formed, explicit action identifier
// (e.g. "cert.deploy" or "cert.challenge.mount"), rejecting bare module names and wildcards.
func ValidateActionName(action string) error {
	a := strings.TrimSpace(action)
	if a == "" {
		return fmt.Errorf("action name must not be empty")
	}
	if strings.Contains(a, "*") {
		return fmt.Errorf("invalid action %q: wildcards are not allowed; list each action explicitly", a)
	}
	if !strings.Contains(a, ".") {
		return fmt.Errorf("invalid action %q: bare module names are not allowed; specify full action name (e.g. %s.<action>)", a, a)
	}
	if !actionNamePattern.MatchString(a) {
		return fmt.Errorf("invalid action %q: must match <module>.<action> lowercase pattern", a)
	}
	return nil
}

// NormalizeEnabledActions trims, validates, deduplicates, and strips redundant sys.* entries
// from an enabled_actions list, returning a non-nil slice.
func NormalizeEnabledActions(actions []string) ([]string, error) {
	out := make([]string, 0, len(actions))
	seen := make(map[string]struct{}, len(actions))
	for _, raw := range actions {
		a := strings.TrimSpace(raw)
		if err := ValidateActionName(a); err != nil {
			return nil, err
		}
		if IsSysAction(a) {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out, nil
}

// HasAction returns true if target is present in actions.
func HasAction(actions []string, target string) bool {
	for _, a := range actions {
		if a == target {
			return true
		}
	}
	return false
}

// HasActionPrefix returns true if any entry in actions starts with prefix.
func HasActionPrefix(actions []string, prefix string) bool {
	for _, a := range actions {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}
