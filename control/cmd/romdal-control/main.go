package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"romdal/control/internal/bootstrap"
	"romdal/control/internal/northbound"
	"romdal/control/internal/scheduler"
	"romdal/control/internal/southbound"
	"romdal/control/internal/store"
	"romdal/control/internal/webhook"
	"romdal/pkg/logging"
	"romdal/pkg/version"
)

type controlConfig struct {
	ListenAddr          string        `yaml:"listen_addr"`
	DBPath              string        `yaml:"db_path"`
	AdminAPIKey         string        `yaml:"admin_api_key"`
	WebhookURL          string        `yaml:"webhook_url"`
	WebhookSecret       string        `yaml:"webhook_secret"`
	TLSCertFile         string        `yaml:"tls_cert_file"`
	TLSKeyFile          string        `yaml:"tls_key_file"`
	PublicURL           string        `yaml:"public_url"`
	InstallArtifactsDir string        `yaml:"install_artifacts_dir"`
	AllowedSigners      string        `yaml:"allowed_signers"`
	AllowedSignersFile  string        `yaml:"allowed_signers_file"`
	CACertPEM           string        `yaml:"ca_cert_pem"`
	CACertFile          string        `yaml:"ca_cert_file"`
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(version.Version)
		return
	}

	cfgPath := flag.String("config", "", "path to control.yaml")
	listenAddr := flag.String("listen", ":8443", "listen address")
	dbPath := flag.String("db", "/var/lib/romdal-control/romdal.db", "SQLite database path")
	adminKey := flag.String("admin-key", "", "northbound admin bearer API key")
	webhookURL := flag.String("webhook-url", "", "outbox webhook target URL")
	webhookSecret := flag.String("webhook-secret", "", "outbox webhook HMAC secret")
	tlsCert := flag.String("tls-cert", "", "TLS certificate PEM file")
	tlsKey := flag.String("tls-key", "", "TLS private key PEM file")
	publicURL := flag.String("public-url", "", "external base URL for bootstrap script links")
	installArtifactsDir := flag.String("install-artifacts-dir", "", "fallback directory containing romdal-agent and romdal-helper binaries")
	allowedSigners := flag.String("allowed-signers", "", "global OpenSSH allowed_signers content for release signature verification")
	allowedSignersFile := flag.String("allowed-signers-file", "", "path to global OpenSSH allowed_signers file")
	caCertFile := flag.String("ca-cert-file", "", "path to CA certificate PEM distributed to enrolled nodes")
	flag.Parse()

	cfg := controlConfig{
		ListenAddr:          *listenAddr,
		DBPath:              *dbPath,
		AdminAPIKey:         *adminKey,
		WebhookURL:          *webhookURL,
		WebhookSecret:       *webhookSecret,
		TLSCertFile:         *tlsCert,
		TLSKeyFile:          *tlsKey,
		PublicURL:           *publicURL,
		InstallArtifactsDir: *installArtifactsDir,
		AllowedSigners:      *allowedSigners,
		AllowedSignersFile:  *allowedSignersFile,
		CACertFile:          *caCertFile,
	}
	if *cfgPath != "" {
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read config: %v\n", err)
			os.Exit(1)
		}
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "parse config: %v\n", err)
			os.Exit(1)
		}
	}
	if v := os.Getenv("ROMDAL_ADMIN_API_KEY"); v != "" && cfg.AdminAPIKey == "" {
		cfg.AdminAPIKey = v
	}
	if v := os.Getenv("ROMDAL_WEBHOOK_SECRET"); v != "" && cfg.WebhookSecret == "" {
		cfg.WebhookSecret = v
	}
	if cfg.AdminAPIKey == "" {
		fmt.Fprintln(os.Stderr, "admin_api_key (or --admin-key / ROMDAL_ADMIN_API_KEY) is required")
		os.Exit(2)
	}
	hasCert := cfg.TLSCertFile != ""
	hasKey := cfg.TLSKeyFile != ""
	if hasCert != hasKey {
		fmt.Fprintln(os.Stderr, "tls_cert_file and tls_key_file must both be specified together (or both omitted when running behind a TLS-terminating reverse proxy)")
		os.Exit(2)
	}

	if cfg.AllowedSigners == "" && cfg.AllowedSignersFile != "" {
		b, err := os.ReadFile(cfg.AllowedSignersFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read allowed_signers_file: %v\n", err)
			os.Exit(2)
		}
		cfg.AllowedSigners = string(b)
	}
	if cfg.CACertPEM == "" && cfg.CACertFile != "" {
		b, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read ca_cert_file: %v\n", err)
			os.Exit(2)
		}
		cfg.CACertPEM = string(b)
	}

	bootstrapOpts := bootstrap.Options{
		PublicURL:      cfg.PublicURL,
		ArtifactsDir:   cfg.InstallArtifactsDir,
		AllowedSigners: cfg.AllowedSigners,
		CACertPEM:      cfg.CACertPEM,
	}
	if err := bootstrap.ValidateOptions(bootstrapOpts); err != nil {
		fmt.Fprintf(os.Stderr, "invalid bootstrap config: %v\n", err)
		os.Exit(2)
	}

	logger := logging.New("romdal-control")
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		logger.Log(logging.Entry{Level: logging.LevelError, Action: "store.open", Result: "FAILED", Msg: err.Error()})
		os.Exit(1)
	}
	defer st.Close()

	sched := scheduler.New(st)
	mux := http.NewServeMux()
	southbound.NewHandler(st, sched).RegisterRoutes(mux)
	northbound.NewHandler(st, sched, cfg.AdminAPIKey).SetBootstrapOptions(bootstrapOpts).RegisterRoutes(mux)
	bootstrap.NewHandler(st, bootstrapOpts).RegisterRoutes(mux)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.WebhookURL != "" {
		wh := webhook.NewDispatcher(st, cfg.WebhookURL, cfg.WebhookSecret, logger)
		go wh.Run(ctx)
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if hasCert && hasKey {
		logger.Log(logging.Entry{
			Level:  logging.LevelInfo,
			Action: "server.start",
			Result: "LISTENING",
			Msg:    "listening on " + cfg.ListenAddr + " (https)",
			Extra:  map[string]any{"tls": true},
		})
		err = srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
	} else {
		logger.Log(logging.Entry{
			Level:  logging.LevelInfo,
			Action: "server.start",
			Result: "LISTENING",
			Msg:    "listening on " + cfg.ListenAddr + " (http; TLS disabled - expected behind TLS-terminating reverse proxy or debug mode)",
			Extra:  map[string]any{"tls": false},
		})
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		logger.Log(logging.Entry{Level: logging.LevelError, Action: "server.stop", Result: "FAILED", Msg: err.Error()})
		os.Exit(1)
	}
}
