package protocol

import (
	"errors"
	"reflect"
	"testing"
)

func TestMergePolicyMapsAndIncrementalConfig(t *testing.T) {
	base := BootstrapConfig{
		EnabledActions: []string{ActionCertDeploy},
		CruiseInterval: "30m",
		Policies: map[string]any{
			"default": map[string]any{
				"cert": []map[string]any{
					{
						"domains":    []string{"a.example.com", "www.a.example.com"},
						"cert_dir":   "/etc/nginx/ssl/a",
						"cert_owner": "root:nginx",
					},
				},
			},
		},
	}

	// 1. Disjoint domain under same policy key ("default") appends rather than overwriting.
	incomingSameKey := BootstrapConfig{
		EnabledActions: []string{ActionCertChallengeMount, ActionCertDeploy, ActionCertChallengeCleanup},
		Policies: map[string]any{
			"default": map[string]any{
				"cert": []map[string]any{
					{
						"domains":       []string{"b.example.com"},
						"challenge_dir": "/var/www/b/.well-known/acme-challenge",
						"cert_dir":      "/etc/nginx/ssl/b",
					},
				},
			},
		},
	}

	merged, err := MergeBootstrapConfigIncremental(base, incomingSameKey)
	if err != nil {
		t.Fatalf("incremental merge failed: %v", err)
	}
	wantActions := []string{ActionCertChallengeCleanup, ActionCertChallengeMount, ActionCertDeploy}
	if !reflect.DeepEqual(merged.EnabledActions, wantActions) {
		t.Fatalf("expected unioned sorted actions %v, got %v", wantActions, merged.EnabledActions)
	}
	if merged.CruiseInterval != "30m" {
		t.Fatalf("expected CruiseInterval 30m preserved, got %q", merged.CruiseInterval)
	}
	defDoc, err := ParsePolicyDoc(merged.Policies["default"])
	if err != nil {
		t.Fatalf("parse merged default policy: %v", err)
	}
	if len(defDoc.Cert) != 2 {
		t.Fatalf("expected 2 cert entries under default, got %d", len(defDoc.Cert))
	}

	// 2. Exact same domain set (reversed order, uppercase, trailing dot) under a different key performs in-place Upsert.
	incomingUpsert := BootstrapConfig{
		CruiseInterval: "15m",
		Policies: map[string]any{
			"site-a-override": map[string]any{
				"cert": []map[string]any{
					{
						"domains":  []string{"WWW.A.EXAMPLE.COM.", "a.example.com"},
						"cert_dir": "/etc/nginx/ssl/a-v2",
					},
				},
			},
		},
	}
	upserted, err := MergeBootstrapConfigIncremental(merged, incomingUpsert)
	if err != nil {
		t.Fatalf("upsert merge failed: %v", err)
	}
	if upserted.CruiseInterval != "15m" {
		t.Fatalf("expected CruiseInterval overridden to 15m, got %q", upserted.CruiseInterval)
	}
	if _, exists := upserted.Policies["site-a-override"]; exists {
		t.Fatalf("expected upsert to update existing policy entry in-place without creating duplicate file key")
	}
	defDoc2, err := ParsePolicyDoc(upserted.Policies["default"])
	if err != nil || len(defDoc2.Cert) != 2 {
		t.Fatalf("expected 2 cert entries after upsert, got %+v err=%v", defDoc2, err)
	}
	if defDoc2.Cert[0]["cert_dir"] != "/etc/nginx/ssl/a-v2" {
		t.Fatalf("expected cert_dir updated to /etc/nginx/ssl/a-v2, got %v", defDoc2.Cert[0]["cert_dir"])
	}

	// 3. Partial SAN overlap (subset, superset, or spanning two entries) returns ErrPolicyConflict.
	for _, bad := range []struct {
		name     string
		incoming map[string]any
	}{
		{
			name: "subset",
			incoming: map[string]any{
				"p": map[string]any{"cert": []map[string]any{{"domains": []string{"a.example.com"}, "cert_dir": "/x"}}},
			},
		},
		{
			name: "superset",
			incoming: map[string]any{
				"p": map[string]any{"cert": []map[string]any{{"domains": []string{"b.example.com", "www.b.example.com"}, "cert_dir": "/x"}}},
			},
		},
		{
			name: "spanning-two-entries",
			incoming: map[string]any{
				"p": map[string]any{"cert": []map[string]any{{"domains": []string{"a.example.com", "b.example.com"}, "cert_dir": "/x"}}},
			},
		},
		{
			name: "duplicate-in-incoming",
			incoming: map[string]any{
				"p1": map[string]any{"cert": []map[string]any{{"domains": []string{"c.example.com"}}}},
				"p2": map[string]any{"cert": []map[string]any{{"domains": []string{"C.EXAMPLE.COM."}}}},
			},
		},
	} {
		if _, err := MergePolicyMaps(merged.Policies, bad.incoming); !errors.Is(err, ErrPolicyConflict) {
			t.Fatalf("%s: expected ErrPolicyConflict, got %v", bad.name, err)
		}
	}
}
