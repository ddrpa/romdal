package nginx

import (
	"context"
	"encoding/json"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/protocol"
)

// Module implements the nginx module on the romdal-agent side, validating remote_params
// and delegating privileged execution to romdal-helper over the zero-trust bridge.
type Module struct{}

// NewModule creates the nginx Module.
func NewModule() *Module {
	return &Module{}
}

// Name returns the module name for nginx actions in enabled_actions.
func (m *Module) Name() string {
	return "nginx"
}

// Actions returns the nginx module action handlers.
func (m *Module) Actions() map[string]sdk.HandlerFunc {
	return map[string]sdk.HandlerFunc{
		protocol.ActionNginxReload: func(ctx context.Context, tctx sdk.TaskContext, remoteParams json.RawMessage) (any, error) {
			if _, err := sdk.ValidateRemoteParams[ReloadParams](remoteParams); err != nil {
				return nil, err
			}
			return sdk.CallHelper(ctx, tctx, protocol.ActionNginxReload, remoteParams)
		},
	}
}
