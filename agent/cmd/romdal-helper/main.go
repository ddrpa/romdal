package main

import (
	"encoding/json"
	"fmt"
	"os"

	"romdal/agent/internal/helper"
	"romdal/pkg/version"
)

func main() {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "--version":
			fmt.Println(version.Version)
			return
		case "--self-check":
			cfg := helper.DefaultConfig()
			if _, err := helper.LoadPolicies(cfg); err != nil {
				fmt.Fprintf(os.Stderr, "self-check failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "romdal-helper must be invoked with no arguments in IPC mode")
		os.Exit(2)
	}

	cfg := helper.DefaultConfig()
	resp := helper.ExecuteIPC(cfg, os.Stdin)
	out, err := json.Marshal(resp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal ipc response: %v\n", err)
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(append(out, '\n'))
	if !resp.OK {
		os.Exit(1)
	}
}
