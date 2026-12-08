package protocol

import (
	"strings"
	"testing"
)

func TestValidateAndNormalizeDomain(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"  WWW.Example.COM. ", "www.example.com"},
		{"xn--nxasmq6b.com", "xn--nxasmq6b.com"},
		{"*.example.com", "*.example.com"},
		{"*.SUB.Example.COM.", "*.sub.example.com"},
		{"a-1.b2.example.co.uk", "a-1.b2.example.co.uk"},
	}
	for _, tc := range valid {
		got, err := ValidateDomain(tc.in)
		if err != nil {
			t.Fatalf("ValidateDomain(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	tooLong := strings.Repeat("a.", 127) + "com" // > 253
	invalid := []string{
		"",
		"   ",
		"localhost",
		"*",
		"*.com",
		"*.*.example.com",
		"foo*.example.com",
		"a.*.example.com",
		"-a.example.com",
		"a-.example.com",
		".example.com",
		"a..example.com",
		"127.0.0.1",
		"a/b.example.com",
		strings.Repeat("a", 64) + ".example.com",
		tooLong,
	}
	for _, in := range invalid {
		if got, err := ValidateDomain(in); err == nil {
			t.Fatalf("ValidateDomain(%q) unexpectedly succeeded with %q", in, got)
		}
	}
}

func TestWildcardFallbackAndMatch(t *testing.T) {
	if wc, ok := WildcardFallback("api.example.com"); !ok || wc != "*.example.com" {
		t.Fatalf("WildcardFallback(api.example.com) = (%q, %v)", wc, ok)
	}
	if _, ok := WildcardFallback("example.com"); ok {
		t.Fatalf("WildcardFallback(example.com) should return false")
	}
	if _, ok := WildcardFallback("*.example.com"); ok {
		t.Fatalf("WildcardFallback(*.example.com) should return false")
	}

	if !MatchDomain("*.example.com", "api.example.com") {
		t.Fatalf("expected *.example.com to match api.example.com")
	}
	if !MatchDomain("*.example.com", "*.example.com") {
		t.Fatalf("expected *.example.com to match *.example.com")
	}
	if MatchDomain("*.example.com", "example.com") {
		t.Fatalf("*.example.com must not match apex example.com")
	}
	if MatchDomain("*.example.com", "a.b.example.com") {
		t.Fatalf("*.example.com must not match multi-level a.b.example.com")
	}

	patterns := []string{"*.example.com", "api.example.com"}
	if m, exact := MatchDomainInList("api.example.com", patterns); m != "api.example.com" || !exact {
		t.Fatalf("expected exact match for api.example.com, got (%q, %v)", m, exact)
	}
	if m, exact := MatchDomainInList("blog.example.com", patterns); m != "*.example.com" || exact {
		t.Fatalf("expected wildcard match for blog.example.com, got (%q, %v)", m, exact)
	}
	if m, _ := MatchDomainInList("a.b.example.com", patterns); m != "" {
		t.Fatalf("expected no match for a.b.example.com, got %q", m)
	}
}
