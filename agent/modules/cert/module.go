package cert

import (
	"context"
	"encoding/json"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/protocol"
)

// Module implements the cert module on the romdal-agent side, validating remote_params
// and delegating privileged execution to romdal-helper over the zero-trust bridge.
type Module struct{}

// NewModule creates the cert Module.
func NewModule() *Module {
	return &Module{}
}

// Name returns the module name for cert actions in enabled_actions.
func (m *Module) Name() string {
	return "cert"
}

// Actions returns the cert module action handlers.
func (m *Module) Actions() map[string]sdk.HandlerFunc {
	return map[string]sdk.HandlerFunc{
		protocol.ActionCertChallengeMount: func(ctx context.Context, tctx sdk.TaskContext, remoteParams json.RawMessage) (any, error) {
			lookupKey, err := sdk.ValidateRemoteParams[ChallengeMountParams](remoteParams)
			if err != nil {
				return nil, err
			}
			if err := validateCertActionDomain(lookupKey, false); err != nil {
				return nil, err
			}
			return sdk.CallHelper(ctx, tctx, protocol.ActionCertChallengeMount, remoteParams)
		},
		protocol.ActionCertDeploy: func(ctx context.Context, tctx sdk.TaskContext, remoteParams json.RawMessage) (any, error) {
			lookupKey, err := sdk.ValidateRemoteParams[CertDeployParams](remoteParams)
			if err != nil {
				return nil, err
			}
			if err := validateCertActionDomain(lookupKey, true); err != nil {
				return nil, err
			}
			return sdk.CallHelper(ctx, tctx, protocol.ActionCertDeploy, remoteParams)
		},
		protocol.ActionCertChallengeCleanup: func(ctx context.Context, tctx sdk.TaskContext, remoteParams json.RawMessage) (any, error) {
			params, err := sdk.ParseRemoteParams[ChallengeCleanupParams](remoteParams)
			if err != nil {
				return nil, err
			}
			if err := protocol.ValidateTaskID(params.MountTaskID); err != nil {
				return nil, sdk.NewError(protocol.ErrInvalidRequest, err.Error())
			}
			return sdk.CallHelper(ctx, tctx, protocol.ActionCertChallengeCleanup, remoteParams)
		},
	}
}

func validateCertActionDomain(rawDomain string, allowWildcard bool) error {
	normDomain, err := protocol.ValidateDomain(rawDomain)
	if err != nil {
		return sdk.NewError(protocol.ErrInvalidRequest, err.Error())
	}
	if !allowWildcard && protocol.IsWildcardDomain(normDomain) {
		return sdk.NewError(protocol.ErrInvalidRequest, "wildcard domain is not allowed for HTTP challenge actions")
	}
	return nil
}
