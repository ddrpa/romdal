package engine

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"romdal/pkg/protocol"
)

func TestConfigValidateSchemesAndDebugMode(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name:    "empty control_url rejected",
			cfg:     Config{},
			wantErr: true,
		},
		{
			name:    "https accepted by default",
			cfg:     Config{ControlURL: "https://control.example.com:8443"},
			wantErr: false,
		},
		{
			name:    "http rejected by default",
			cfg:     Config{ControlURL: "http://127.0.0.1:8080"},
			wantErr: true,
		},
		{
			name:    "debug_mode allows arbitrary http host",
			cfg:     Config{ControlURL: "http://10.0.0.5:8080", DebugMode: true},
			wantErr: false,
		},
		{
			name:    "unsupported scheme rejected even with debug_mode",
			cfg:     Config{ControlURL: "ftp://control.local/path", DebugMode: true},
			wantErr: true,
		},
		{
			name:    "missing host rejected",
			cfg:     Config{ControlURL: "https://", DebugMode: true},
			wantErr: true,
		},
		{
			name:    "bare module name rejected in enabled_actions",
			cfg:     Config{ControlURL: "https://control.example.com", EnabledActions: []string{"cert"}},
			wantErr: true,
		},
		{
			name:    "wildcard rejected in enabled_actions",
			cfg:     Config{ControlURL: "https://control.example.com", EnabledActions: []string{"cert.*"}},
			wantErr: true,
		},
		{
			name:    "empty enabled_actions allowed",
			cfg:     Config{ControlURL: "https://control.example.com"},
			wantErr: false,
		},
		{
			name:    "redundant sys action allowed in enabled_actions",
			cfg:     Config{ControlURL: "https://control.example.com", EnabledActions: []string{"sys.mode", "cert.deploy"}},
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfigWithOptionsDebugOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(cfgPath, []byte("control_url: \"http://192.168.1.10:8080\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadConfig(cfgPath); err == nil {
		t.Fatal("expected LoadConfig to reject http:// without debug_mode")
	}

	cfg, err := LoadConfigWithOptions(cfgPath, LoadOptions{DebugMode: true})
	if err != nil {
		t.Fatalf("expected LoadConfigWithOptions(DebugMode=true) to succeed, got: %v", err)
	}
	if !cfg.DebugMode || !cfg.UsesPlainHTTP() {
		t.Fatalf("unexpected flags after override: debug=%v plain=%v", cfg.DebugMode, cfg.UsesPlainHTTP())
	}
}

func TestControlClientHTTPSDowngradeAndDebugHTTP(t *testing.T) {
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/enroll":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"node_id":"n-http","node_token":"tok-http"}`))
		case "/bundle.tar.gz":
			_, _ = w.Write([]byte("bundle-bytes"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer plainSrv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL+r.URL.Path, http.StatusFound)
	}))
	defer tlsSrv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0644); err != nil {
		t.Fatal(err)
	}

	// 1. Strict mode blocks HTTPS -> HTTP redirect downgrade.
	strictCfg := Config{ControlURL: tlsSrv.URL, CACertPath: caPath}
	strictCfg.ApplyDefaults()
	strictClient, err := NewControlClient(strictCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strictClient.Enroll(context.Background(), protocol.EnrollRequest{BootstrapToken: "t", Hostname: "h"}); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("expected redirect downgrade error, got: %v", err)
	}

	// 2. Strict mode blocks external http:// bundle URL.
	bundleDest := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := strictClient.DownloadReleaseBundle(context.Background(), Credentials{}, "0.2.0", plainSrv.URL+"/bundle.tar.gz", bundleDest); err == nil || !strings.Contains(err.Error(), "insecure http://") {
		t.Fatalf("expected DownloadReleaseBundle to reject http:// in strict mode, got: %v", err)
	}

	// 3. Debug mode allows plain HTTP control_url and http:// bundle downloads.
	debugCfg := Config{ControlURL: plainSrv.URL, DebugMode: true}
	debugCfg.ApplyDefaults()
	debugClient, err := NewControlClient(debugCfg)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := debugClient.Enroll(context.Background(), protocol.EnrollRequest{BootstrapToken: "t", Hostname: "h"})
	if err != nil || resp.NodeID != "n-http" {
		t.Fatalf("expected Enroll over HTTP in debug mode to succeed, got resp=%+v err=%v", resp, err)
	}
	if err := debugClient.DownloadReleaseBundle(context.Background(), Credentials{}, "0.2.0", plainSrv.URL+"/bundle.tar.gz", bundleDest); err != nil {
		t.Fatalf("expected DownloadReleaseBundle over HTTP in debug mode to succeed, got: %v", err)
	}
	gotBytes, err := os.ReadFile(bundleDest)
	if err != nil || string(gotBytes) != "bundle-bytes" {
		t.Fatalf("unexpected bundle contents: %q err=%v", string(gotBytes), err)
	}
}

func TestDeployExampleAgentConfigs(t *testing.T) {
	paths := []struct {
		name      string
		rel       string
		wantCA    string
		wantPorts bool
	}{
		{name: "minimal", rel: "../../../deploy/examples/minimal/agent.yaml", wantCA: ""},
		{name: "full", rel: "../../../deploy/examples/full/agent.yaml", wantCA: "/etc/romdal/ca.crt"},
	}
	for _, tc := range paths {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Clean(tc.rel))
			if err != nil {
				t.Fatalf("read %s: %v", tc.rel, err)
			}
			var strictCfg Config
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if err := dec.Decode(&strictCfg); err != nil {
				t.Fatalf("strict decode %s: %v", tc.rel, err)
			}

			cfg, err := LoadConfig(filepath.Clean(tc.rel))
			if err != nil {
				t.Fatalf("LoadConfig(%s): %v", tc.rel, err)
			}
			if cfg.CACertPath != tc.wantCA {
				t.Fatalf("CACertPath = %q, want %q", cfg.CACertPath, tc.wantCA)
			}
			if !cfg.ShouldUseSudo() {
				t.Fatal("expected ShouldUseSudo() == true")
			}
			if cfg.DebugMode {
				t.Fatal("expected DebugMode == false")
			}
			if tc.name == "minimal" {
				want := []string{"cert.challenge.mount", "cert.deploy", "cert.rollback", "cert.challenge.cleanup"}
				if !reflect.DeepEqual(cfg.EnabledActions, want) {
					t.Fatalf("unexpected minimal EnabledActions: %v, want %v", cfg.EnabledActions, want)
				}
			} else {
				want := []string{"cert.challenge.mount", "cert.deploy", "cert.rollback", "cert.challenge.cleanup", "nginx.reload"}
				if !reflect.DeepEqual(cfg.EnabledActions, want) {
					t.Fatalf("unexpected full EnabledActions: %v, want %v", cfg.EnabledActions, want)
				}
			}
			if cfg.StateDir != "/var/lib/romdal" || cfg.CruiseInterval != time.Hour ||
				cfg.BurstTTL != 6*time.Hour || cfg.MaxTaskRetries != 5 ||
				cfg.TaskTimeout != 2*time.Minute || cfg.HTTPTimeout != 30*time.Second {
				t.Fatalf("unexpected defaults/values: %+v", cfg)
			}
		})
	}
}
