package protocol

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrPolicyConflict indicates an incoming policy partially overlaps existing SAN domains.
var ErrPolicyConflict = errors.New("policy conflict")

// BootstrapAction defines the lifecycle operation bound to a one-time bootstrap token.
type BootstrapAction string

const (
	BootstrapActionInstall BootstrapAction = "install"
	BootstrapActionRevoke  BootstrapAction = "revoke"
)

// PolicyDoc represents the structured YAML/JSON schema of a policy file under policies.d.
type PolicyDoc struct {
	Cert []map[string]any `yaml:"cert" json:"cert"`
}

// BootstrapConfig holds operator-supplied per-node initialization and policy configuration
// delivered to romdal-control and persisted in nodes.config_json.
type BootstrapConfig struct {
	DebugMode      *bool          `json:"debug_mode,omitempty"`
	EnabledActions []string       `json:"enabled_actions,omitempty"`
	CruiseInterval string         `json:"cruise_interval,omitempty"`
	CruiseJitter   string         `json:"cruise_jitter,omitempty"`
	BurstTTL       string         `json:"burst_ttl,omitempty"`
	MaxTaskRetries int            `json:"max_task_retries,omitempty"`
	TaskTimeout    string         `json:"task_timeout,omitempty"`
	HTTPTimeout    string         `json:"http_timeout,omitempty"`
	ReleaseVersion string         `json:"release_version,omitempty"`
	Policies       map[string]any `json:"policies,omitempty"`
}

// ParsePolicyDoc parses a policy entry (YAML string, PolicyDoc, or map) and validates/normalizes
// each cert entry's domains list.
func ParsePolicyDoc(val any) (*PolicyDoc, error) {
	if val == nil {
		return &PolicyDoc{}, nil
	}
	var doc PolicyDoc
	switch v := val.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("policy document must not be empty")
		}
		if err := yaml.Unmarshal([]byte(v), &doc); err != nil {
			return nil, fmt.Errorf("invalid cert schema (cert must be a list of domain policies): %w", err)
		}
	case PolicyDoc:
		doc = v
	case *PolicyDoc:
		if v == nil {
			return &PolicyDoc{}, nil
		}
		doc = *v
	default:
		raw, err := yaml.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("marshal policy: %w", err)
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("invalid cert schema (cert must be a list of domain policies): %w", err)
		}
	}

	out := make([]map[string]any, len(doc.Cert))
	for idx, entry := range doc.Cert {
		if entry == nil {
			return nil, fmt.Errorf("cert[%d] must not be null", idx)
		}
		domains, err := extractNormalizedDomains(entry["domains"])
		if err != nil {
			return nil, fmt.Errorf("cert[%d]: %w", idx, err)
		}
		cloned := cloneStringAnyMap(entry)
		cloned["domains"] = domains
		out[idx] = cloned
	}
	return &PolicyDoc{Cert: out}, nil
}

// MergePolicyMaps deterministically merges incoming policies onto base policies:
// - Disjoint domains append to files[policyName] (even if policyName already exists).
// - Exact same normalized domain set performs an in-place Upsert at the existing location.
// - Partial SAN overlap (subset, superset, or spanning multiple entries) returns ErrPolicyConflict.
func MergePolicyMaps(base, incoming map[string]any) (map[string]any, error) {
	type certEntry struct {
		fields       map[string]any
		normDomains  []string
		domainSetKey string
	}
	type entryRef struct {
		policyName string
		idx        int
	}

	files := make(map[string][]certEntry)
	domainOwner := make(map[string]entryRef)

	baseKeys := sortedMapKeys(base)
	for _, policyName := range baseKeys {
		doc, err := ParsePolicyDoc(base[policyName])
		if err != nil {
			return nil, fmt.Errorf("base policy %q: %w", policyName, err)
		}
		for _, entry := range doc.Cert {
			domains := entry["domains"].([]string)
			for _, d := range domains {
				if prev, exists := domainOwner[d]; exists {
					return nil, fmt.Errorf("%w: duplicate cert domain %q in base policy %q (already in %q)", ErrPolicyConflict, d, policyName, prev.policyName)
				}
			}
			idx := len(files[policyName])
			files[policyName] = append(files[policyName], certEntry{
				fields:       cloneStringAnyMap(entry),
				normDomains:  append([]string(nil), domains...),
				domainSetKey: canonicalDomainSetKey(domains),
			})
			for _, d := range domains {
				domainOwner[d] = entryRef{policyName: policyName, idx: idx}
			}
		}
	}

	incomingKeys := sortedMapKeys(incoming)
	seenIncoming := make(map[string]string)
	for _, inPolicyName := range incomingKeys {
		doc, err := ParsePolicyDoc(incoming[inPolicyName])
		if err != nil {
			return nil, fmt.Errorf("incoming policy %q: %w", inPolicyName, err)
		}
		for _, entry := range doc.Cert {
			domains := entry["domains"].([]string)
			for _, d := range domains {
				if prev, dup := seenIncoming[d]; dup {
					return nil, fmt.Errorf("%w: duplicate cert domain %q in incoming policy %q (already defined in %q)", ErrPolicyConflict, d, inPolicyName, prev)
				}
				seenIncoming[d] = inPolicyName
			}

			var matchedRef *entryRef
			partial := false
			for _, d := range domains {
				ref, ok := domainOwner[d]
				if !ok {
					if matchedRef != nil {
						partial = true
						break
					}
					continue
				}
				if matchedRef == nil {
					r := ref
					matchedRef = &r
				} else if matchedRef.policyName != ref.policyName || matchedRef.idx != ref.idx {
					partial = true
					break
				}
			}
			if partial {
				return nil, fmt.Errorf("%w: incoming domains %v partially overlap existing policies", ErrPolicyConflict, domains)
			}

			if matchedRef == nil {
				idx := len(files[inPolicyName])
				files[inPolicyName] = append(files[inPolicyName], certEntry{
					fields:       cloneStringAnyMap(entry),
					normDomains:  append([]string(nil), domains...),
					domainSetKey: canonicalDomainSetKey(domains),
				})
				for _, d := range domains {
					domainOwner[d] = entryRef{policyName: inPolicyName, idx: idx}
				}
				continue
			}

			existing := &files[matchedRef.policyName][matchedRef.idx]
			inSetKey := canonicalDomainSetKey(domains)
			if existing.domainSetKey != inSetKey || len(existing.normDomains) != len(domains) {
				return nil, fmt.Errorf("%w: incoming domains %v partially overlap existing policy %q domains %v", ErrPolicyConflict, domains, matchedRef.policyName, existing.normDomains)
			}
			// Exact same domain set: Upsert in-place preserving existing policy file placement.
			existing.fields = cloneStringAnyMap(entry)
		}
	}

	if len(files) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(files))
	for policyName, entries := range files {
		if len(entries) == 0 {
			continue
		}
		certList := make([]map[string]any, len(entries))
		for i, e := range entries {
			certList[i] = cloneStringAnyMap(e.fields)
		}
		out[policyName] = map[string]any{
			"cert": certList,
		}
	}
	return out, nil
}

// MergeBootstrapConfigIncremental merges incoming onto base:
// - EnabledActions are unioned, normalized, deduplicated, and sorted.
// - Policies are merged via MergePolicyMaps.
// - Scalar fields override base only when explicitly specified in incoming.
func MergeBootstrapConfigIncremental(base, incoming BootstrapConfig) (BootstrapConfig, error) {
	out := base
	if base.DebugMode != nil {
		v := *base.DebugMode
		out.DebugMode = &v
	}
	if incoming.DebugMode != nil {
		v := *incoming.DebugMode
		out.DebugMode = &v
	}

	combinedActions := make([]string, 0, len(base.EnabledActions)+len(incoming.EnabledActions))
	combinedActions = append(combinedActions, base.EnabledActions...)
	combinedActions = append(combinedActions, incoming.EnabledActions...)
	normActions, err := NormalizeEnabledActions(combinedActions)
	if err != nil {
		return BootstrapConfig{}, fmt.Errorf("invalid enabled_actions: %w", err)
	}
	sort.Strings(normActions)
	out.EnabledActions = normActions

	if incoming.CruiseInterval != "" {
		out.CruiseInterval = incoming.CruiseInterval
	}
	if incoming.CruiseJitter != "" {
		out.CruiseJitter = incoming.CruiseJitter
	}
	if incoming.BurstTTL != "" {
		out.BurstTTL = incoming.BurstTTL
	}
	if incoming.MaxTaskRetries > 0 {
		out.MaxTaskRetries = incoming.MaxTaskRetries
	}
	if incoming.TaskTimeout != "" {
		out.TaskTimeout = incoming.TaskTimeout
	}
	if incoming.HTTPTimeout != "" {
		out.HTTPTimeout = incoming.HTTPTimeout
	}
	if incoming.ReleaseVersion != "" {
		out.ReleaseVersion = incoming.ReleaseVersion
	}

	mergedPolicies, err := MergePolicyMaps(base.Policies, incoming.Policies)
	if err != nil {
		return BootstrapConfig{}, err
	}
	out.Policies = mergedPolicies

	return out, nil
}

func extractNormalizedDomains(raw any) ([]string, error) {
	if raw == nil {
		return nil, fmt.Errorf("missing required domains list")
	}
	var items []string
	switch v := raw.(type) {
	case []string:
		items = v
	case []any:
		items = make([]string, len(v))
		for i, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("domains[%d] must be a string, got %T", i, elem)
			}
			items[i] = s
		}
	default:
		return nil, fmt.Errorf("domains must be a list of strings, got %T", raw)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("domains list must not be empty")
	}
	seen := make(map[string]struct{}, len(items))
	norm := make([]string, 0, len(items))
	for i, item := range items {
		d, err := ValidateDomain(item)
		if err != nil {
			return nil, fmt.Errorf("domains[%d]: %w", i, err)
		}
		if _, dup := seen[d]; dup {
			return nil, fmt.Errorf("duplicate domain %q in domains list", d)
		}
		seen[d] = struct{}{}
		norm = append(norm, d)
	}
	return norm, nil
}

func canonicalDomainSetKey(domains []string) string {
	sorted := append([]string(nil), domains...)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func cloneStringAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		switch tv := v.(type) {
		case []string:
			dst[k] = append([]string(nil), tv...)
		case map[string]any:
			dst[k] = cloneStringAnyMap(tv)
		default:
			dst[k] = v
		}
	}
	return dst
}

// RevokeAckRequest is sent by revoke.sh after host uninstall completes.
type RevokeAckRequest struct {
	BootstrapToken string `json:"bootstrap_token,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
}
