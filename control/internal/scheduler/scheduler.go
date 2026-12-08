package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"romdal/control/internal/store"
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

// MaxChainTasks limits the number of tasks allowed in a single chained submission.
const MaxChainTasks = 16

// TaskChainStep defines a recursive follow-up task triggered on parent success or failure.
type TaskChainStep struct {
	TaskType     string          `json:"task_type"`
	RemoteParams json.RawMessage `json:"remote_params,omitempty"`
	OnSuccess    *TaskChainStep  `json:"on_success,omitempty"`
	OnFailure    *TaskChainStep  `json:"on_failure,omitempty"`
}

// SubmitTaskRequest is the northbound payload for POST /api/v1/tasks.
type SubmitTaskRequest struct {
	NodeID       string          `json:"node_id"`
	TaskType     string          `json:"task_type"`
	RemoteParams json.RawMessage `json:"remote_params"`
	AutoBurst    bool            `json:"auto_burst"`
	OnSuccess    *TaskChainStep  `json:"on_success,omitempty"`
	OnFailure    *TaskChainStep  `json:"on_failure,omitempty"`
}

// SubmitTaskResult holds the root task and (for chained requests) the chain_id and full task list.
type SubmitTaskResult struct {
	Task    *store.TaskRecord  `json:"task"`
	ChainID string             `json:"chain_id,omitempty"`
	Tasks   []store.TaskRecord `json:"tasks,omitempty"`
}

// SubmitTask validates target node status & capabilities and enqueues a single task atomically.
func (s *Scheduler) SubmitTask(ctx context.Context, req SubmitTaskRequest) (*store.TaskRecord, error) {
	res, err := s.SubmitTaskGraph(ctx, req)
	if err != nil {
		return nil, err
	}
	return res.Task, nil
}

// SubmitTaskGraph validates every step in a linear/branching task chain against node capabilities
// and enqueues all tasks in a single SQLite transaction.
func (s *Scheduler) SubmitTaskGraph(ctx context.Context, req SubmitTaskRequest) (*SubmitTaskResult, error) {
	if req.NodeID == "" || req.TaskType == "" {
		return nil, fmt.Errorf("%w: node_id and task_type are required", ErrInvalidTask)
	}

	root := &TaskChainStep{
		TaskType:     req.TaskType,
		RemoteParams: req.RemoteParams,
		OnSuccess:    req.OnSuccess,
		OnFailure:    req.OnFailure,
	}
	var steps []store.SubmitChainStepInput
	if err := flattenChainSteps(root, -1, "", &steps); err != nil {
		return nil, err
	}

	node, err := s.store.GetNode(ctx, req.NodeID)
	if err != nil {
		return nil, err
	}
	if node.Status != protocol.NodeStatusActive {
		return nil, store.ErrNodeRevoked
	}

	for i, step := range steps {
		if err := validateNodeCapability(node, step.TaskType, step.RemoteParams); err != nil {
			return nil, fmt.Errorf("step %d (%s): %w", i, step.TaskType, err)
		}
	}

	chainID, tasks, err := s.store.SubmitTaskChain(ctx, req.NodeID, req.AutoBurst, steps)
	if err != nil {
		return nil, err
	}
	res := &SubmitTaskResult{
		Task:    &tasks[0],
		ChainID: chainID,
	}
	if chainID != "" {
		res.Tasks = tasks
	}
	return res, nil
}

func flattenChainSteps(step *TaskChainStep, parentIdx int, trigger protocol.TaskTrigger, out *[]store.SubmitChainStepInput) error {
	if step == nil {
		return nil
	}
	if len(*out) >= MaxChainTasks {
		return fmt.Errorf("%w: task chain exceeds maximum of %d steps", ErrInvalidTask, MaxChainTasks)
	}
	if strings.TrimSpace(step.TaskType) == "" {
		return fmt.Errorf("%w: chained step task_type is required", ErrInvalidTask)
	}
	prio := 0
	if strings.HasPrefix(step.TaskType, "sys.") {
		prio = 100
	}
	curIdx := len(*out)
	*out = append(*out, store.SubmitChainStepInput{
		TaskType:     step.TaskType,
		Priority:     prio,
		RemoteParams: step.RemoteParams,
		ParentIndex:  parentIdx,
		TriggerOn:    trigger,
	})
	if err := flattenChainSteps(step.OnSuccess, curIdx, protocol.TriggerOnSuccess, out); err != nil {
		return err
	}
	if err := flattenChainSteps(step.OnFailure, curIdx, protocol.TriggerOnFailure, out); err != nil {
		return err
	}
	return nil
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

// AckTask delegates to the store to transition task state and unlock chained follow-up tasks.
func (s *Scheduler) AckTask(ctx context.Context, nodeID string, req protocol.AckRequest) (bool, error) {
	return s.store.AckTask(ctx, nodeID, req)
}

func validateNodeCapability(node *store.NodeRecord, taskType string, remoteParams json.RawMessage) error {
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
		case protocol.ActionCertChallengeMount, protocol.ActionCertDeploy, protocol.ActionCertChallengeCleanup, protocol.ActionCertRollback:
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
		if (taskType == protocol.ActionCertChallengeMount || taskType == protocol.ActionCertChallengeCleanup) && protocol.IsWildcardDomain(normDomain) {
			return fmt.Errorf("%w: wildcard domain is not allowed for %s", ErrInvalidTask, taskType)
		}
		if taskType == protocol.ActionCertRollback {
			if tv, ok := rawMap["target_version"]; ok && tv != nil {
				num, ok := tv.(float64)
				if !ok || num < 0 || num != float64(int(num)) {
					return fmt.Errorf("%w: target_version must be a non-negative integer", ErrInvalidTask)
				}
			}
		}
		if matched, _ := protocol.MatchDomainInList(normDomain, node.Capabilities.Resources["cert"]); matched == "" {
			return fmt.Errorf("%w: node %s has no local policy for cert domain %q", ErrCapabilityDenied, node.NodeID, normDomain)
		}
	case "nginx":
		if taskType != protocol.ActionNginxReload {
			return fmt.Errorf("%w: unknown nginx task_type %q", ErrInvalidTask, taskType)
		}
		if len(remoteParams) > 0 {
			var rawMap map[string]any
			if err := json.Unmarshal(remoteParams, &rawMap); err != nil {
				return fmt.Errorf("%w: invalid remote_params json: %v", ErrInvalidTask, err)
			}
			if len(rawMap) > 0 {
				return fmt.Errorf("%w: nginx.reload does not accept remote_params fields", ErrInvalidTask)
			}
		}
	}
	return nil
}
