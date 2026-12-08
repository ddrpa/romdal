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

func main() {
	logger := logging.New("romdal-agent")

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "--version":
			fmt.Println(version.Version)
			return
		case "--self-check":
			fs := flag.NewFlagSet("self-check", flag.ExitOnError)
			cfgPath := fs.String("config", engine.DefaultAgentConfigPath, "path to agent.yaml")
			debugMode := fs.Bool("debug", false, "enable debug mode (allows insecure http:// control_url)")
			_ = fs.Parse(os.Args[2:])
			if _, err := os.Stat(*cfgPath); os.IsNotExist(err) {
				// During preflight before config exists, exit 0 cleanly if binary runs.
				return
			}
			if _, err := engine.LoadConfigWithOptions(*cfgPath, engine.LoadOptions{DebugMode: *debugMode}); err != nil {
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
	cfgPath := fs.String("config", engine.DefaultAgentConfigPath, "path to agent.yaml")
	debugMode := fs.Bool("debug", false, "enable debug mode (allows insecure http:// control_url)")
	_ = fs.Parse(os.Args[1:])

	cfg, err := engine.LoadConfigWithOptions(*cfgPath, engine.LoadOptions{DebugMode: *debugMode})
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
	cfgPath := fs.String("config", engine.DefaultAgentConfigPath, "path to agent.yaml")
	token := fs.String("token", "", "one-time bootstrap token")
	force := fs.Bool("force", false, "overwrite existing credentials.json")
	debugMode := fs.Bool("debug", false, "enable debug mode (allows insecure http:// control_url)")
	_ = fs.Parse(args)

	if *token == "" {
		fmt.Fprintln(os.Stderr, "enroll requires --token <bootstrap_token>")
		os.Exit(2)
	}

	cfg, err := engine.LoadConfigWithOptions(*cfgPath, engine.LoadOptions{DebugMode: *debugMode})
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
