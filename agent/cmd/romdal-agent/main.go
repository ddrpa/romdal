package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"romdal/agent/internal/bridge"
	"romdal/agent/internal/engine"
	"romdal/pkg/logging"
	"romdal/pkg/version"
)

// agentConfigPath is the fixed configuration file path read by romdal-agent.
// Production binaries always read /etc/romdal/agent.yaml without CLI or env overrides.
// E2E tests may inject a temp path strictly at link time via -ldflags "-X 'main.agentConfigPath=...'".
var agentConfigPath = engine.DefaultAgentConfigPath

func main() {
	logger := logging.New("romdal-agent")

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "--version":
			fmt.Println(version.Version)
			return
		case "--allow-install-over":
			if len(os.Args) < 3 {
				fmt.Fprintln(os.Stderr, "--allow-install-over requires <installed_version>")
				os.Exit(2)
			}
			if !engine.AllowInstallOver(os.Args[2], version.Version) {
				os.Exit(1)
			}
			return
		case "apply-bootstrap":
			runApplyBootstrap(os.Args[2:])
			return
		case "--self-check":
			fs := flag.NewFlagSet("self-check", flag.ExitOnError)
			debugMode := fs.Bool("debug", false, "enable debug mode (allows insecure http:// control_url)")
			_ = fs.Parse(os.Args[2:])
			if _, err := os.Stat(agentConfigPath); os.IsNotExist(err) {
				// During preflight before config exists, exit 0 cleanly if binary runs.
				return
			}
			if _, err := engine.LoadConfigWithOptions(agentConfigPath, engine.LoadOptions{DebugMode: *debugMode}); err != nil {
				fmt.Fprintf(os.Stderr, "self-check failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "enroll":
			runEnroll(os.Args[2:], logger)
			return
		}
	}

	fs := flag.NewFlagSet("romdal-agent", flag.ExitOnError)
	debugMode := fs.Bool("debug", false, "enable debug mode (allows insecure http:// control_url)")
	_ = fs.Parse(os.Args[1:])

	cfg, err := engine.LoadConfigWithOptions(agentConfigPath, engine.LoadOptions{DebugMode: *debugMode})
	if err != nil {
		logger.Log(logging.Entry{Level: logging.LevelError, Action: "startup", Result: "FAILED", Msg: err.Error()})
		os.Exit(1)
	}
	warnDebugMode(logger, cfg, "startup")
	client, err := engine.NewControlClient(cfg)
	if err != nil {
		logger.Log(logging.Entry{Level: logging.LevelError, Action: "startup", Result: "FAILED", Msg: err.Error()})
		os.Exit(1)
	}
	br := bridge.NewExecBridge(cfg.HelperBinPath)
	br.UseSudo = cfg.ShouldUseSudo()

	eng, err := engine.NewEngine(cfg, client, br, logger)
	if err != nil {
		logger.Log(logging.Entry{Level: logging.LevelError, Action: "startup", Result: "FAILED", Msg: err.Error()})
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := eng.RunOnce(ctx); err != nil {
		logger.Log(logging.Entry{Level: logging.LevelError, Action: "engine.run", Result: "FAILED", Msg: err.Error()})
		os.Exit(1)
	}
}

func runEnroll(args []string, logger *logging.Logger) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	token := fs.String("token", "", "one-time bootstrap token")
	force := fs.Bool("force", false, "overwrite existing credentials.json")
	debugMode := fs.Bool("debug", false, "enable debug mode (allows insecure http:// control_url)")
	_ = fs.Parse(args)

	if *token == "" {
		fmt.Fprintln(os.Stderr, "enroll requires --token <bootstrap_token>")
		os.Exit(2)
	}

	cfg, err := engine.LoadConfigWithOptions(agentConfigPath, engine.LoadOptions{DebugMode: *debugMode})
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	warnDebugMode(logger, cfg, "enroll")
	client, err := engine.NewControlClient(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init client: %v\n", err)
		os.Exit(1)
	}
	br := bridge.NewExecBridge(cfg.HelperBinPath)
	br.UseSudo = cfg.ShouldUseSudo()

	eng, err := engine.NewEngine(cfg, client, br, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init engine: %v\n", err)
		os.Exit(1)
	}

	creds, err := eng.Enroll(context.Background(), *token, *force)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("enrolled node_id=%s\n", creds.NodeID)
}

func runApplyBootstrap(args []string) {
	fs := flag.NewFlagSet("apply-bootstrap", flag.ExitOnError)
	incomingPath := fs.String("incoming", "", "path to incoming bootstrap JSON payload")
	agentCfgPath := fs.String("agent-config", engine.DefaultAgentConfigPath, "path to agent.yaml")
	policiesDir := fs.String("policies-dir", engine.DefaultPoliciesDir, "path to policies.d directory")
	credsPath := fs.String("credentials", engine.DefaultCredentialsPath, "path to credentials.json")
	stateDir := fs.String("state-dir", "/var/lib/romdal", "default state_dir for fresh install")
	helperBin := fs.String("helper-bin", engine.DefaultHelperBinPath, "default helper_bin_path for fresh install")
	noSudo := fs.Bool("no-sudo", false, "write use_sudo: false on fresh install (rootless testing)")
	skipChown := fs.Bool("skip-chown", false, "skip chown calls (rootless testing)")
	_ = fs.Parse(args)

	if *incomingPath == "" {
		fmt.Fprintln(os.Stderr, "apply-bootstrap requires --incoming <path>")
		os.Exit(2)
	}

	incremental, err := engine.ApplyBootstrapConfig(engine.ApplyBootstrapOptions{
		IncomingPath:    *incomingPath,
		AgentConfigPath: *agentCfgPath,
		PoliciesDir:     *policiesDir,
		CredentialsPath: *credsPath,
		StateDir:        *stateDir,
		HelperBinPath:   *helperBin,
		NoSudo:          *noSudo,
		SkipChown:       *skipChown,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "apply-bootstrap failed: %v\n", err)
		os.Exit(1)
	}
	mode := "fresh"
	if incremental {
		mode = "incremental"
	}
	fmt.Printf("bootstrap applied mode=%s\n", mode)
}

func warnDebugMode(logger *logging.Logger, cfg engine.Config, action string) {
	if cfg.UsesPlainHTTP() {
		logger.Log(logging.Entry{
			Level:  logging.LevelWarn,
			Action: action,
			Result: "INSECURE_HTTP",
			Msg:    "plaintext http:// communication enabled; bearer tokens and certificate private keys are NOT encrypted - do not use in production",
			Extra: map[string]any{
				"control_url": cfg.ControlURL,
				"debug_mode":  cfg.DebugMode,
			},
		})
		return
	}
	if cfg.DebugMode {
		logger.Log(logging.Entry{
			Level:  logging.LevelWarn,
			Action: action,
			Result: "DEBUG_MODE",
			Msg:    "debug_mode is enabled (control_url currently uses https://); disable debug_mode in production",
			Extra: map[string]any{
				"control_url": cfg.ControlURL,
				"debug_mode":  true,
			},
		})
	}
}
