package sysmod

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/protocol"
)

// ModeSetter updates the agent's local cruise/burst polling mode.
type ModeSetter func(mode protocol.NodeMode)

// ReleaseFetcher downloads release metadata and bundle for sys.upgrade.
type ReleaseFetcher interface {
	FetchRelease(ctx context.Context, version, stagingDir string) (bundleFile, manifestFile, sigFile string, err error)
}

// Module implements built-in system actions: sys.mode and sys.upgrade.
type Module struct {
	stateDir       string
	setMode        ModeSetter
	releaseFetcher ReleaseFetcher
}

// NewModule creates the built-in sysmod Module.
func NewModule(stateDir string, setMode ModeSetter, fetcher ReleaseFetcher) *Module {
	return &Module{
		stateDir:       stateDir,
		setMode:        setMode,
		releaseFetcher: fetcher,
	}
}

func (m *Module) Name() string {
	return "sys"
}

func (m *Module) Actions() map[string]sdk.HandlerFunc {
	return map[string]sdk.HandlerFunc{
		"sys.mode":    sdk.TypedHandler(m.handleMode),
		"sys.upgrade": sdk.TypedHandler(m.handleUpgrade),
	}
}

func (m *Module) handleMode(_ context.Context, _ sdk.TaskContext, p *protocol.SysModeParams) (any, error) {
	if p.Mode != protocol.ModeCruise && p.Mode != protocol.ModeBurst {
		return nil, sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("invalid mode %q", p.Mode))
	}
	if m.setMode != nil {
		m.setMode(p.Mode)
	}
	return map[string]any{
		"mode": p.Mode,
	}, nil
}

func (m *Module) handleUpgrade(ctx context.Context, tctx sdk.TaskContext, p *protocol.SysUpgradeParams) (any, error) {
	if m.releaseFetcher == nil {
		return nil, sdk.NewError(protocol.ErrInternal, "release fetcher not configured")
	}
	if tctx.Bridge == nil {
		return nil, sdk.NewError(protocol.ErrInternal, "helper bridge not configured")
	}

	stagingDir := filepath.Join(m.stateDir, "staging")
	if err := os.MkdirAll(stagingDir, 0700); err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, err.Error())
	}

	bundleFile, manifestFile, sigFile, err := m.releaseFetcher.FetchRelease(ctx, p.Version, stagingDir)
	if err != nil {
		return nil, sdk.NewError(protocol.ErrInternal, fmt.Sprintf("fetch release %s: %v", p.Version, err))
	}
	defer func() {
		_ = os.Remove(filepath.Join(stagingDir, bundleFile))
		_ = os.Remove(filepath.Join(stagingDir, manifestFile))
		_ = os.Remove(filepath.Join(stagingDir, sigFile))
	}()

	ipcParams, _ := json.Marshal(protocol.SelfUpdateIPCParams{
		BundleFile:   bundleFile,
		ManifestFile: manifestFile,
		SigFile:      sigFile,
	})
	return sdk.CallHelper(ctx, tctx, protocol.ActionSysSelfUpdate, ipcParams)
}
