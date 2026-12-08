package protocol

import (
	"fmt"
	"strings"
)

// NormalizeDomain trims whitespace, lowercases, and strips a single trailing dot.
func NormalizeDomain(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.ToLower(d)
	d = strings.TrimSuffix(d, ".")
	return d
}

// ValidateDomain normalizes and validates a DNS domain or single-level leftmost wildcard domain.
func ValidateDomain(raw string) (string, error) {
	d := NormalizeDomain(raw)
	if d == "" {
		return "", fmt.Errorf("domain must not be empty")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("domain %q exceeds maximum length of 253", d)
	}
	if strings.ContainsAny(d, " \t\r\n/\\") {
		return "", fmt.Errorf("domain %q contains illegal whitespace or path characters", d)
	}
	if strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return "", fmt.Errorf("domain %q has empty label", d)
	}

	labels := strings.Split(d, ".")
	startIdx := 0
	if labels[0] == "*" {
		if len(labels) < 3 {
			return "", fmt.Errorf("wildcard domain %q must have at least 3 labels", d)
		}
		startIdx = 1
	} else if len(labels) < 2 {
		return "", fmt.Errorf("domain %q must have at least 2 labels", d)
	}

	for i := startIdx; i < len(labels); i++ {
		if !isValidDNSLabel(labels[i]) {
			return "", fmt.Errorf("domain %q contains invalid label %q", d, labels[i])
		}
	}

	// Reject all-numeric TLDs (e.g. IPv4 literals like 127.0.0.1).
	if isAllDigits(labels[len(labels)-1]) {
		return "", fmt.Errorf("domain %q TLD must not be all numeric", d)
	}

	return d, nil
}

// IsWildcardDomain reports whether the normalized domain starts with "*.".
func IsWildcardDomain(domain string) bool {
	return strings.HasPrefix(NormalizeDomain(domain), "*.")
}

// WildcardFallback returns the single-level wildcard pattern (e.g. "*.example.com")
// for a non-wildcard domain with at least 3 labels.
func WildcardFallback(domain string) (string, bool) {
	d := NormalizeDomain(domain)
	if d == "" || strings.HasPrefix(d, "*.") {
		return "", false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 3 {
		return "", false
	}
	return "*." + strings.Join(labels[1:], "."), true
}

// MatchDomain reports whether pattern matches target (exact or single-level wildcard).
func MatchDomain(pattern, target string) bool {
	p := NormalizeDomain(pattern)
	t := NormalizeDomain(target)
	if p == "" || t == "" {
		return false
	}
	if p == t {
		return true
	}
	if strings.HasPrefix(p, "*.") && !strings.HasPrefix(t, "*.") {
		wc, ok := WildcardFallback(t)
		return ok && wc == p
	}
	return false
}

// MatchDomainInList checks whether requested matches any pattern in patterns.
// Exact matches take precedence over single-level wildcard matches.
func MatchDomainInList(requested string, patterns []string) (matched string, exact bool) {
	req := NormalizeDomain(requested)
	if req == "" {
		return "", false
	}
	for _, p := range patterns {
		np := NormalizeDomain(p)
		if np != "" && np == req {
			return np, true
		}
	}
	if !strings.HasPrefix(req, "*.") {
		if wc, ok := WildcardFallback(req); ok {
			for _, p := range patterns {
				np := NormalizeDomain(p)
				if np != "" && np == wc {
					return wc, false
				}
			}
		}
	}
	return "", false
}

func isValidDNSLabel(label string) bool {
	if len(label) < 1 || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return false
		}
		if (i == 0 || i == len(label)-1) && !isAlphaNum {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
