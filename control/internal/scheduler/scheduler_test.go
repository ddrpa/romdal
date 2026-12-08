package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"romdal/control/internal/store"
	"romdal/pkg/protocol"
)

func setupTestScheduler(t *testing.T) (*Scheduler, *store.Store, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "romdal.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	tok, _, err := st.CreateBootstrapTokenWithSpec(ctx, store.CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{
				protocol.ActionCertChallengeMount,
				protocol.ActionCertDeploy,
				protocol.ActionCertChallengeCleanup,
			},
			Policies: map[string]any{
				"site": map[string]any{
					"cert": []map[string]any{
						{"domains": []string{"www.example.com", "*.wild.example.com"}},
					},
				},
			},
		},
		TTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: tok,
		Hostname:       "web-01",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{
				protocol.ActionCertChallengeMount,
				protocol.ActionCertDeploy,
				protocol.ActionCertChallengeCleanup,
			},
			Resources:    map[string][]string{"cert": {"www.example.com", "*.wild.example.com"}},
			AgentVersion:   "0.2.0",
			CurrentMode:    protocol.ModeCruise,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return New(st), st, nodeID
}

func TestSchedulerDomainCapabilityValidation(t *testing.T) {
	sched, _, nodeID := setupTestScheduler(t)
	ctx := context.Background()

	// 1. Exact domain match (with normalization).
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertChallengeMount,
		RemoteParams: json.RawMessage(`{"domain":"WWW.EXAMPLE.COM.","file_name":"tok12345","token_body":"abc"}`),
	}); err != nil {
		t.Fatalf("expected exact domain match to succeed, got %v", err)
	}

	// 2. Single-level wildcard match for subdomain.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertChallengeMount,
		RemoteParams: json.RawMessage(`{"domain":"api.wild.example.com","file_name":"tok12345","token_body":"abc"}`),
	}); err != nil {
		t.Fatalf("expected wildcard domain match to succeed, got %v", err)
	}

	// 3. Literal wildcard allowed on cert.deploy, rejected on cert.challenge.mount/cleanup.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"*.wild.example.com","fullchain_pem":"c","private_key_pem":"k"}`),
	}); err != nil {
		t.Fatalf("expected wildcard cert.deploy to succeed, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertChallengeMount,
		RemoteParams: json.RawMessage(`{"domain":"*.wild.example.com","file_name":"tok12345","token_body":"abc"}`),
	}); !errors.Is(err, ErrInvalidTask) {
		t.Fatalf("expected ErrInvalidTask for wildcard challenge mount, got %v", err)
	}

	// 4. Missing or invalid domain rejected with ErrInvalidTask.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"fullchain_pem":"c","private_key_pem":"k"}`),
	}); !errors.Is(err, ErrInvalidTask) {
		t.Fatalf("expected ErrInvalidTask for missing domain, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"*.com","fullchain_pem":"c","private_key_pem":"k"}`),
	}); !errors.Is(err, ErrInvalidTask) {
		t.Fatalf("expected ErrInvalidTask for invalid domain, got %v", err)
	}

	// 5. Unmatched domain rejected with ErrCapabilityDenied.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"other.example.net","fullchain_pem":"c","private_key_pem":"k"}`),
	}); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for unmatched domain, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"a.b.wild.example.com","fullchain_pem":"c","private_key_pem":"k"}`),
	}); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for multi-level subdomain, got %v", err)
	}
}

func TestSchedulerActionAllowlist(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "romdal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	enrollWithActions := func(actions []string) string {
		tok, _, err := st.CreateBootstrapToken(ctx, nil, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		id, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
			BootstrapToken: tok,
			Hostname:       "web",
			Capabilities: protocol.NodeCapabilities{
				EnabledActions: actions,
				Resources:      map[string][]string{"cert": {"www.example.com"}},
				CurrentMode:    protocol.ModeCruise,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	certDeployOnlyNode := enrollWithActions([]string{protocol.ActionCertDeploy})
	staleRollbackNode := enrollWithActions([]string{protocol.ActionCertDeploy, "cert.rollback"})
	emptyNode := enrollWithActions([]string{})
	sched := New(st)

	// 1. Partial action allowlist: cert.deploy allowed, disabled actions denied; sys.* still allowed on empty node.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       certDeployOnlyNode,
		TaskType:     protocol.ActionCertDeploy,
		AutoBurst:    true,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"}`),
	}); err != nil {
		t.Fatalf("expected cert.deploy to succeed on certDeployOnlyNode, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       certDeployOnlyNode,
		TaskType:     protocol.ActionCertChallengeMount,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","file_name":"tok12345","token_body":"abc"}`),
	}); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for disabled cert.challenge.mount, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       emptyNode,
		TaskType:     "sys.mode",
		RemoteParams: json.RawMessage(`{"mode":"burst"}`),
	}); err != nil {
		t.Fatalf("expected sys.mode to succeed on emptyNode, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       emptyNode,
		TaskType:     "sys.upgrade",
		RemoteParams: json.RawMessage(`{"version":"0.3.0"}`),
	}); err != nil {
		t.Fatalf("expected sys.upgrade to succeed on emptyNode, got %v", err)
	}

	// 2. Removed actions (cert.rollback, nginx.reload) are rejected.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       certDeployOnlyNode,
		TaskType:     "nginx.reload",
		RemoteParams: json.RawMessage(`{}`),
	}); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for removed nginx.reload, got %v", err)
	}
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       staleRollbackNode,
		TaskType:     "cert.rollback",
		RemoteParams: json.RawMessage(`{"domain":"www.example.com"}`),
	}); !errors.Is(err, ErrInvalidTask) {
		t.Fatalf("expected ErrInvalidTask for removed cert.rollback, got %v", err)
	}
}

func TestSchedulerRejectsInactiveNode(t *testing.T) {
	sched, st, nodeID := setupTestScheduler(t)
	ctx := context.Background()

	marked, err := st.MarkInactiveNodes(ctx, time.Now().UTC().Add(3*time.Hour))
	if err != nil || marked != 1 {
		t.Fatalf("expected node marked inactive, got marked=%d err=%v", marked, err)
	}

	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"}`),
	}); !errors.Is(err, store.ErrNodeInactive) {
		t.Fatalf("expected store.ErrNodeInactive on SubmitTask, got %v", err)
	}

	if _, err := sched.QueueModeChange(ctx, nodeID, protocol.ModeBurst); !errors.Is(err, store.ErrNodeInactive) {
		t.Fatalf("expected store.ErrNodeInactive on QueueModeChange, got %v", err)
	}

	if _, _, err := sched.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{
		EnabledActions: []string{protocol.ActionCertChallengeMount, protocol.ActionCertDeploy, protocol.ActionCertChallengeCleanup},
		Resources:      map[string][]string{"cert": {"www.example.com", "*.wild.example.com"}},
		AgentVersion:   "0.2.0",
		Hostname:       "web-01",
		CurrentMode:    protocol.ModeCruise,
	}); err != nil {
		t.Fatalf("PollNextTask recovery failed: %v", err)
	}

	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"}`),
	}); err != nil {
		t.Fatalf("expected SubmitTask to succeed after recovery, got %v", err)
	}
}

func TestSchedulerChallengeCleanupValidation(t *testing.T) {
	sched, st, nodeA := setupTestScheduler(t)
	ctx := context.Background()

	// Enroll a second node B and a third node C without cert.challenge.cleanup enabled.
	tokB, _, _ := st.CreateBootstrapToken(ctx, nil, time.Minute)
	nodeB, _, _ := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: tokB,
		Hostname:       "web-02",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{protocol.ActionCertChallengeMount, protocol.ActionCertChallengeCleanup},
			Resources:      map[string][]string{"cert": {"www.example.com"}},
			CurrentMode:    protocol.ModeCruise,
		},
	})
	tokC, _, _ := st.CreateBootstrapToken(ctx, nil, time.Minute)
	nodeC, _, _ := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: tokC,
		Hostname:       "web-03",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{protocol.ActionCertChallengeMount},
			Resources:      map[string][]string{"cert": {"www.example.com"}},
			CurrentMode:    protocol.ModeCruise,
		},
	})

	mountTask, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeA,
		TaskType:     protocol.ActionCertChallengeMount,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","file_name":"tok12345","token_body":"abc"}`),
	})
	if err != nil {
		t.Fatalf("submit mount failed: %v", err)
	}
	deployTask, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeA,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"}`),
	})
	if err != nil {
		t.Fatalf("submit deploy failed: %v", err)
	}
	mountTaskC, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeC,
		TaskType:     protocol.ActionCertChallengeMount,
		RemoteParams: json.RawMessage(`{"domain":"www.example.com","file_name":"tok12345","token_body":"abc"}`),
	})
	if err != nil {
		t.Fatalf("submit mount on nodeC failed: %v", err)
	}

	// 1. Valid cleanup referencing mountTask on nodeA succeeds.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeA,
		TaskType:     protocol.ActionCertChallengeCleanup,
		RemoteParams: json.RawMessage(`{"mount_task_id":"` + mountTask.TaskID + `"}`),
	}); err != nil {
		t.Fatalf("expected valid cert.challenge.cleanup to succeed, got %v", err)
	}

	// 2. Reject unknown mount_task_id, non-mount task, cross-node mount_task_id, legacy params, invalid ID.
	invalidCases := []struct {
		name   string
		nodeID string
		params string
	}{
		{"unknown_task", nodeA, `{"mount_task_id":"task-does-not-exist"}`},
		{"wrong_task_type", nodeA, `{"mount_task_id":"` + deployTask.TaskID + `"}`},
		{"cross_node", nodeB, `{"mount_task_id":"` + mountTask.TaskID + `"}`},
		{"legacy_params", nodeA, `{"domain":"www.example.com","file_name":"tok12345"}`},
		{"traversal_id", nodeA, `{"mount_task_id":"../evil"}`},
		{"empty_params", nodeA, `{}`},
	}
	for _, tc := range invalidCases {
		if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
			NodeID:       tc.nodeID,
			TaskType:     protocol.ActionCertChallengeCleanup,
			RemoteParams: json.RawMessage(tc.params),
		}); !errors.Is(err, ErrInvalidTask) {
			t.Fatalf("%s: expected ErrInvalidTask, got %v", tc.name, err)
		}
	}

	// 3. Node without cert.challenge.cleanup enabled returns ErrCapabilityDenied.
	if _, err := sched.SubmitTask(ctx, SubmitTaskRequest{
		NodeID:       nodeC,
		TaskType:     protocol.ActionCertChallengeCleanup,
		RemoteParams: json.RawMessage(`{"mount_task_id":"` + mountTaskC.TaskID + `"}`),
	}); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for disabled cert.challenge.cleanup, got %v", err)
	}
}
