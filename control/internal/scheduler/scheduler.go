package scheduler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"romdal/control/internal/store"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
)

var (
	ErrCapabilityDenied = errors.New("node capability check failed")
	ErrInvalidTask      = errors.New("invalid task request")
)

// Scheduler orchestrates task validation, capability matching, and mode coordination.
type Scheduler struct {
	store *store.Store
}

// New creates a Scheduler.
func New(st *store.Store) *Scheduler {
	return &Scheduler{store: st}
}

// SubmitTaskRequest is the northbound payload for POST /api/v1/tasks.
type SubmitTaskRequest struct {
	NodeID       string          `json:"node_id"`
	TaskType     string          `json:"task_type"`
	RemoteParams json.RawMessage `json:"remote_params"`
	AutoBurst    bool            `json:"auto_burst"`
}

// SubmitTask validates target node status & capabilities and enqueues a single task atomically.
func (s *Scheduler) SubmitTask(ctx context.Context, req SubmitTaskRequest) (*store.TaskRecord, error) {
	if req.NodeID == "" || req.TaskType == "" {
		return nil, fmt.Errorf("%w: node_id and task_type are required", ErrInvalidTask)
	}

	node, err := s.store.GetNode(ctx, req.NodeID)
	if err != nil {
		return nil, err
	}
	switch node.Status {
	case protocol.NodeStatusActive:
	case protocol.NodeStatusInactive:
		return nil, store.ErrNodeInactive
	default:
		return nil, store.ErrNodeRevoked
	}

	if err := s.validateTaskSubmission(ctx, node, req); err != nil {
		return nil, err
	}

	prio := 0
	if protocol.IsSysAction(req.TaskType) {
		prio = 100
	}

	return s.store.SubmitTask(ctx, store.SubmitTaskInput{
		NodeID:       req.NodeID,
		TaskType:     req.TaskType,
		Priority:     prio,
		RemoteParams: req.RemoteParams,
		AutoBurst:    req.AutoBurst,
	})
}

// QueueModeChange enqueues a high-priority sys.mode command for nodeID.
func (s *Scheduler) QueueModeChange(ctx context.Context, nodeID string, mode protocol.NodeMode) (*store.TaskRecord, error) {
	if mode != protocol.ModeCruise && mode != protocol.ModeBurst {
		return nil, fmt.Errorf("%w: invalid mode %q", ErrInvalidTask, mode)
	}
	params, _ := json.Marshal(protocol.SysModeParams{Mode: mode})
	return s.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     "sys.mode",
		RemoteParams: params,
	})
}

// PollNextTask delegates to the store to claim the next hanging or pending task.
func (s *Scheduler) PollNextTask(ctx context.Context, nodeID string, caps protocol.NodeCapabilities) (*protocol.TaskEnvelope, protocol.NodeMode, error) {
	return s.store.PollNextTask(ctx, nodeID, caps)
}

// AckTask delegates to the store to transition task state.
func (s *Scheduler) AckTask(ctx context.Context, nodeID string, req protocol.AckRequest) error {
	return s.store.AckTask(ctx, nodeID, req)
}

// RunLivenessMonitor periodically marks nodes that have exceeded their poll threshold as INACTIVE.
func (s *Scheduler) RunLivenessMonitor(ctx context.Context, interval time.Duration, logger *logging.Logger) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			marked, err := s.store.MarkInactiveNodes(ctx, time.Now().UTC())
			if err != nil {
				if ctx.Err() == nil && logger != nil {
					logger.Log(logging.Entry{
						Level:  logging.LevelError,
						Action: "node.liveness",
						Result: "FAILED",
						Msg:    err.Error(),
					})
				}
				continue
			}
			if marked > 0 && logger != nil {
				logger.Log(logging.Entry{
					Level:  logging.LevelInfo,
					Action: "node.liveness",
					Result: "MARKED_INACTIVE",
					Msg:    fmt.Sprintf("marked %d node(s) inactive", marked),
				})
			}
		}
	}
}

func (s *Scheduler) validateTaskSubmission(ctx context.Context, node *store.NodeRecord, req SubmitTaskRequest) error {
	taskType := req.TaskType
	remoteParams := req.RemoteParams
	if protocol.IsSysAction(taskType) {
		return nil
	}
	if !protocol.HasAction(node.Capabilities.EnabledActions, taskType) {
		return fmt.Errorf("%w: action %q is not enabled on node %s", ErrCapabilityDenied, taskType, node.NodeID)
	}
	parts := strings.SplitN(taskType, ".", 2)
	module := parts[0]

	switch module {
	case "cert":
		switch taskType {
		case protocol.ActionCertChallengeCleanup:
			if len(bytes.TrimSpace(remoteParams)) == 0 {
				return fmt.Errorf("%w: cert.challenge.cleanup requires remote_params JSON object", ErrInvalidTask)
			}
			var p struct {
				MountTaskID string `json:"mount_task_id"`
			}
			dec := json.NewDecoder(bytes.NewReader(remoteParams))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				return fmt.Errorf("%w: invalid cert.challenge.cleanup remote_params: %v", ErrInvalidTask, err)
			}
			var trailing any
			if err := dec.Decode(&trailing); err != io.EOF {
				return fmt.Errorf("%w: invalid cert.challenge.cleanup remote_params: trailing data", ErrInvalidTask)
			}
			if err := protocol.ValidateTaskID(p.MountTaskID); err != nil {
				return fmt.Errorf("%w: invalid remote_params.mount_task_id: %v", ErrInvalidTask, err)
			}
			mountTask, err := s.store.GetTask(ctx, p.MountTaskID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("%w: referenced mount_task_id %q not found", ErrInvalidTask, p.MountTaskID)
				}
				return err
			}
			if mountTask.TaskType != protocol.ActionCertChallengeMount {
				return fmt.Errorf("%w: referenced task %q has type %q, expected %s", ErrInvalidTask, p.MountTaskID, mountTask.TaskType, protocol.ActionCertChallengeMount)
			}
			if mountTask.NodeID != req.NodeID {
				return fmt.Errorf("%w: referenced mount_task_id %q belongs to a different node", ErrInvalidTask, p.MountTaskID)
			}
			return nil
		case protocol.ActionCertChallengeMount, protocol.ActionCertDeploy:
		default:
			return fmt.Errorf("%w: unknown cert task_type %q", ErrInvalidTask, taskType)
		}
		var rawMap map[string]any
		if len(remoteParams) == 0 || json.Unmarshal(remoteParams, &rawMap) != nil {
			return fmt.Errorf("%w: cert task requires remote_params JSON object", ErrInvalidTask)
		}
		rawDomain, _ := rawMap["domain"].(string)
		normDomain, err := protocol.ValidateDomain(rawDomain)
		if err != nil {
			return fmt.Errorf("%w: invalid remote_params.domain: %v", ErrInvalidTask, err)
		}
		if taskType == protocol.ActionCertChallengeMount && protocol.IsWildcardDomain(normDomain) {
			return fmt.Errorf("%w: wildcard domain is not allowed for %s", ErrInvalidTask, taskType)
		}
		if matched, _ := protocol.MatchDomainInList(normDomain, node.Capabilities.Resources["cert"]); matched == "" {
			return fmt.Errorf("%w: node %s has no local policy for cert domain %q", ErrCapabilityDenied, node.NodeID, normDomain)
		}
	}
	return nil
}
