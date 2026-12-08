package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"romdal/pkg/protocol"
)

func TestStoreLifecycleConcurrencyLeaseAndScrub(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "romdal.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	// 1. Bootstrap token single-use & enroll.
	bootTok, _, err := st.CreateBootstrapToken(ctx, map[string]string{"env": "prod"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, nodeTok, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: bootTok,
		Hostname:       "web-01",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{protocol.ActionCertDeploy},
			Resources:      map[string][]string{"cert": {"site-a.example.com"}},
			AgentVersion:   "0.1.0",
			CurrentMode:    protocol.ModeCruise,
		},
	})
	if err != nil {
		t.Fatalf("EnrollNode failed: %v", err)
	}
	// Reusing same bootstrap token must fail.
	if _, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{BootstrapToken: bootTok, Hostname: "web-02"}); !errors.Is(err, ErrInvalidBootstrapTok) {
		t.Fatalf("expected ErrInvalidBootstrapTok on reuse, got %v", err)
	}
	if _, err := st.AuthenticateNode(ctx, nodeID, nodeTok); err != nil {
		t.Fatalf("AuthenticateNode failed: %v", err)
	}

	// 2. Submit task with auto_burst=true -> inserts high-priority sys.mode(burst) + cert.deploy.
	params := json.RawMessage(`{"domain":"site-a.example.com","fullchain_pem":"CERT","private_key_pem":"SUPER_SECRET_KEY"}`)
	taskRec, err := st.SubmitTask(ctx, SubmitTaskInput{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: params,
		AutoBurst:    true,
	})
	if err != nil {
		t.Fatalf("SubmitTask failed: err=%v", err)
	}

	// 3. First poll receives sys.mode(burst) due to priority=100.
	env1, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{
		EnabledActions: []string{protocol.ActionCertDeploy},
		Resources:      map[string][]string{"cert": {"site-a.example.com"}},
		CurrentMode:    protocol.ModeCruise,
	})
	if err != nil || env1 == nil || env1.TaskType != "sys.mode" {
		t.Fatalf("expected sys.mode first, got %+v (err=%v)", env1, err)
	}
	_, _ = st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: env1.TaskID, Status: protocol.AckSucceeded})

	// 4. Second poll receives cert.deploy; unacked DISPATCHED task is returned immediately on re-poll without lease wait.
	env2, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{
		EnabledActions: []string{protocol.ActionCertDeploy},
		Resources:      map[string][]string{"cert": {"site-a.example.com"}},
		CurrentMode:    protocol.ModeBurst,
	})
	if err != nil || env2 == nil || env2.TaskID != taskRec.TaskID {
		t.Fatalf("expected cert.deploy, got %+v (err=%v)", env2, err)
	}
	env2Retry, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	if err != nil || env2Retry == nil || env2Retry.TaskID != taskRec.TaskID {
		t.Fatalf("expected immediate re-dispatch of hanging task %s, got %+v (err=%v)", taskRec.TaskID, env2Retry, err)
	}

	// 5. Ack SUCCEEDED (with Attempts: 3 -> RetryCount == 2) scrubs private_key_pem from tasks.remote_params_json.
	if _, err := st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: taskRec.TaskID, Status: protocol.AckSucceeded, Attempts: 3}); err != nil {
		t.Fatal(err)
	}
	doneTask, err := st.GetTask(ctx, taskRec.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if doneTask.RetryCount != 2 {
		t.Fatalf("expected RetryCount=2 after Attempts=3, got %d", doneTask.RetryCount)
	}
	if strings.Contains(string(doneTask.RemoteParams), "SUPER_SECRET_KEY") || !strings.Contains(string(doneTask.RemoteParams), "[REDACTED]") {
		t.Fatalf("expected private_key_pem to be redacted, got %s", string(doneTask.RemoteParams))
	}

	// 6. Concurrent writes stress check (no SQLITE_BUSY).
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, err := st.CreateBootstrapToken(ctx, nil, time.Minute)
			if err != nil {
				t.Errorf("concurrent write %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	// 7. Revoke immediately invalidates token.
	if _, _, err := st.RevokeNodeWithToken(ctx, nodeID, protocol.BootstrapActionRevoke, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateNode(ctx, nodeID, nodeTok); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("expected ErrNodeRevoked, got %v", err)
	}
}

func TestStoreBootstrapReenrollRevokeAndLatestRelease(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "romdal.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	// 1. InspectBootstrapToken is read-only and respects action filtering.
	installTok, _, err := st.CreateBootstrapTokenWithSpec(ctx, CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Tags:   map[string]string{"env": "prod"},
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{protocol.ActionCertDeploy},
			CruiseInterval: "30m",
			Policies: map[string]any{
				"site-a": map[string]any{
					"cert": []map[string]any{
						{"domains": []string{"site-a.example.com"}, "challenge_dir": "/var/www/a"},
					},
				},
			},
		},
		TTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.InspectBootstrapToken(ctx, installTok, protocol.BootstrapActionInstall)
	if err != nil || rec.Config.CruiseInterval != "30m" || len(rec.Config.Policies) != 1 {
		t.Fatalf("InspectBootstrapToken failed: rec=%+v err=%v", rec, err)
	}
	if _, err := st.InspectBootstrapToken(ctx, installTok, protocol.BootstrapActionReenroll); !errors.Is(err, ErrInvalidBootstrapTok) {
		t.Fatalf("expected ErrInvalidBootstrapTok on mismatched action, got %v", err)
	}

	nodeID, oldNodeTok, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: installTok,
		Hostname:       "web-01",
		Capabilities:   protocol.NodeCapabilities{AgentVersion: "0.1.0", CurrentMode: protocol.ModeCruise},
	})
	if err != nil {
		t.Fatal(err)
	}

	gotNode, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if gotNode.Config.CruiseInterval != "30m" || len(gotNode.Config.Policies) != 1 {
		t.Fatalf("expected persisted node config, got %+v", gotNode.Config)
	}
	nodesList, err := st.ListNodes(ctx)
	if err != nil || len(nodesList) != 1 || len(nodesList[0].Config.Policies) != 1 {
		t.Fatalf("expected ListNodes to include persisted config, got %+v err=%v", nodesList, err)
	}

	// 2. Reenroll token without config preserves existing nodes.config_json.
	reenrollTok, _, err := st.CreateBootstrapTokenWithSpec(ctx, CreateBootstrapTokenInput{
		Action:         protocol.BootstrapActionReenroll,
		TargetNodeID:   nodeID,
		TTL:            time.Minute,
		RevokeExisting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateNode(ctx, nodeID, oldNodeTok); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("expected old token to be revoked immediately, got %v", err)
	}
	reID, newNodeTok, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: reenrollTok,
		Hostname:       "web-01",
		Capabilities:   protocol.NodeCapabilities{AgentVersion: "0.2.0", CurrentMode: protocol.ModeCruise},
	})
	if err != nil {
		t.Fatalf("reenroll failed: %v", err)
	}
	if reID != nodeID || newNodeTok == oldNodeTok {
		t.Fatalf("expected same node_id %s and new token, got %s", nodeID, reID)
	}
	if _, err := st.AuthenticateNode(ctx, nodeID, newNodeTok); err != nil {
		t.Fatalf("new token should authenticate: %v", err)
	}
	afterReenrollNode, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if afterReenrollNode.Config.CruiseInterval != "30m" || len(afterReenrollNode.Config.Policies) != 1 {
		t.Fatalf("expected empty reenroll config to preserve existing config, got %+v", afterReenrollNode.Config)
	}

	// 2b. Reenroll token with partial config + new policies replaces policies while preserving untouched fields.
	reenrollTok2, _, err := st.CreateBootstrapTokenWithSpec(ctx, CreateBootstrapTokenInput{
		Action:       protocol.BootstrapActionReenroll,
		TargetNodeID: nodeID,
		Config: protocol.BootstrapConfig{
			CruiseInterval: "15m",
			Policies: map[string]any{
				"site-b": map[string]any{
					"cert": []map[string]any{
						{"domains": []string{"site-b.example.com"}, "challenge_dir": "/var/www/b"},
					},
				},
			},
		},
		TTL:            time.Minute,
		RevokeExisting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: reenrollTok2,
		Hostname:       "web-01",
		Capabilities:   protocol.NodeCapabilities{AgentVersion: "0.2.0", CurrentMode: protocol.ModeCruise},
	}); err != nil {
		t.Fatalf("second reenroll failed: %v", err)
	}
	updatedNode, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if updatedNode.Config.CruiseInterval != "15m" ||
		len(updatedNode.Config.EnabledActions) != 1 || updatedNode.Config.EnabledActions[0] != protocol.ActionCertDeploy ||
		updatedNode.Config.Policies["site-b"] == nil || updatedNode.Config.Policies["site-a"] != nil {
		t.Fatalf("unexpected merged node config after reenroll: %+v", updatedNode.Config)
	}

	// 3. RevokeNodeWithToken issues a revoke/uninstall token that cannot be used for EnrollNode.
	revTok, _, err := st.RevokeNodeWithToken(ctx, nodeID, protocol.BootstrapActionUninstall, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{BootstrapToken: revTok, Hostname: "web-01"}); !errors.Is(err, ErrInvalidBootstrapTok) {
		t.Fatalf("expected revoke token to be rejected by EnrollNode, got %v", err)
	}
	ackedNode, act, err := st.ConfirmHostRevoke(ctx, revTok, "web-01")
	if err != nil || ackedNode != nodeID || act != protocol.BootstrapActionUninstall {
		t.Fatalf("ConfirmHostRevoke failed: node=%s act=%s err=%v", ackedNode, act, err)
	}
	if _, _, err := st.ConfirmHostRevoke(ctx, revTok, "web-01"); !errors.Is(err, ErrInvalidBootstrapTok) {
		t.Fatalf("expected replay of ConfirmHostRevoke to fail, got %v", err)
	}

	// 4. GetLatestRelease picks highest SemVer.
	for _, ver := range []string{"0.1.0", "0.10.0", "0.2.0"} {
		if err := st.UpsertRelease(ctx, ReleaseRecord{
			Version:      ver,
			BundleSHA256: "abc",
			ManifestJSON: json.RawMessage(`{}`),
			SignaturePEM: "sig",
		}); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := st.GetLatestRelease(ctx)
	if err != nil || latest.Version != "0.10.0" {
		t.Fatalf("expected latest release 0.10.0, got %+v err=%v", latest, err)
	}
}

func TestStoreRetryingAndTerminalFailedAck(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "romdal.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	bootTok, _, err := st.CreateBootstrapToken(ctx, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: bootTok,
		Hostname:       "web-retry",
		Capabilities:   protocol.NodeCapabilities{EnabledActions: []string{protocol.ActionCertDeploy}, CurrentMode: protocol.ModeBurst},
	})
	if err != nil {
		t.Fatal(err)
	}

	params := json.RawMessage(`{"domain":"site-a.example.com","private_key_pem":"TOP_SECRET"}`)
	taskRec, err := st.SubmitTask(ctx, SubmitTaskInput{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: params,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Poll once -> DISPATCHED.
	env, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	if err != nil || env == nil || env.TaskID != taskRec.TaskID {
		t.Fatalf("expected task, got %+v err=%v", env, err)
	}

	// Send >5 RETRYING signals: must stay DISPATCHED, not scrub, and not dead-letter.
	for i := 1; i <= 6; i++ {
		if _, err := st.AckTask(ctx, nodeID, protocol.AckRequest{
			TaskID:       taskRec.TaskID,
			Status:       protocol.AckRetrying,
			Attempts:     i,
			ErrorCode:    protocol.ErrNginxReloadFailed,
			ErrorMessage: "nginx reload failed",
		}); err != nil {
			t.Fatalf("AckTask(RETRYING) failed: %v", err)
		}
	}
	if _, err := st.AckTask(ctx, nodeID, protocol.AckRequest{
		TaskID: taskRec.TaskID,
		Status: protocol.AckStatus("FAILED"),
	}); err == nil {
		t.Fatal("expected unknown ack status FAILED to be rejected")
	}
	midTask, err := st.GetTask(ctx, taskRec.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if midTask.Status != protocol.TaskStatusDispatched || midTask.RetryCount != 6 {
		t.Fatalf("expected DISPATCHED with RetryCount=6, got status=%s retry=%d", midTask.Status, midTask.RetryCount)
	}
	if !strings.Contains(string(midTask.RemoteParams), "TOP_SECRET") {
		t.Fatalf("expected params not scrubbed while retrying, got %s", string(midTask.RemoteParams))
	}
	events, err := st.FetchPendingOutbox(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.EventType == "task.dead_letter" || ev.EventType == "task.retrying" {
			t.Fatalf("unexpected outbox event during RETRYING: %s", ev.EventType)
		}
	}

	// Agent sends TERMINAL_FAILED with Attempts=5 -> DEAD_LETTER + scrub + task.dead_letter outbox.
	if _, err := st.AckTask(ctx, nodeID, protocol.AckRequest{
		TaskID:       taskRec.TaskID,
		Status:       protocol.AckTerminalFailed,
		Attempts:     7,
		ErrorCode:    protocol.ErrNginxReloadFailed,
		ErrorMessage: "max retries exhausted",
	}); err != nil {
		t.Fatal(err)
	}
	deadTask, err := st.GetTask(ctx, taskRec.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if deadTask.Status != protocol.TaskStatusDeadLetter || deadTask.RetryCount != 7 {
		t.Fatalf("expected DEAD_LETTER with RetryCount=7, got status=%s retry=%d", deadTask.Status, deadTask.RetryCount)
	}
	if strings.Contains(string(deadTask.RemoteParams), "TOP_SECRET") || !strings.Contains(string(deadTask.RemoteParams), "[REDACTED]") {
		t.Fatalf("expected private_key_pem scrubbed on DEAD_LETTER, got %s", string(deadTask.RemoteParams))
	}
	events, err = st.FetchPendingOutbox(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundDLQ := false
	for _, ev := range events {
		if ev.EventType == "task.dead_letter" {
			foundDLQ = true
		}
	}
	if !foundDLQ {
		t.Fatalf("expected task.dead_letter outbox event")
	}
}

func TestStoreSubmitTaskGeneratesUniqueTaskIDs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "unique-ids.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	bootTok, _, err := st.CreateBootstrapToken(ctx, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: bootTok,
		Hostname:       "web-unique",
		Capabilities:   protocol.NodeCapabilities{EnabledActions: []string{protocol.ActionCertDeploy}, CurrentMode: protocol.ModeBurst},
	})
	if err != nil {
		t.Fatal(err)
	}

	params := json.RawMessage(`{"domain":"site-a.example.com"}`)
	task1, err := st.SubmitTask(ctx, SubmitTaskInput{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: params,
	})
	if err != nil {
		t.Fatalf("first SubmitTask failed: %v", err)
	}
	task2, err := st.SubmitTask(ctx, SubmitTaskInput{
		NodeID:       nodeID,
		TaskType:     protocol.ActionCertDeploy,
		RemoteParams: params,
	})
	if err != nil {
		t.Fatalf("second SubmitTask failed: %v", err)
	}
	if !strings.HasPrefix(task1.TaskID, "task-") || !strings.HasPrefix(task2.TaskID, "task-") {
		t.Fatalf("expected task- prefix, got %q and %q", task1.TaskID, task2.TaskID)
	}
	if task1.TaskID == task2.TaskID {
		t.Fatalf("expected distinct task IDs for repeated submissions, got %q", task1.TaskID)
	}
}

func TestSubmitTaskChainAndLifecycle(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "romdal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	tok, _, err := st.CreateBootstrapToken(ctx, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: tok,
		Hostname:       "web-chain",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{protocol.ActionCertDeploy, protocol.ActionCertRollback, protocol.ActionNginxReload},
			Resources:      map[string][]string{"cert": {"site-a.example.com"}},
			CurrentMode:    protocol.ModeBurst,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Happy path: cert.deploy -> on_success: nginx.reload -> on_failure: cert.rollback.
	steps := []SubmitChainStepInput{
		{
			TaskType:     protocol.ActionCertDeploy,
			RemoteParams: json.RawMessage(`{"domain":"site-a.example.com","fullchain_pem":"C","private_key_pem":"K"}`),
			ParentIndex:  -1,
		},
		{
			TaskType:     protocol.ActionNginxReload,
			RemoteParams: json.RawMessage(`{}`),
			ParentIndex:  0,
			TriggerOn:    protocol.TriggerOnSuccess,
		},
		{
			TaskType:     protocol.ActionCertRollback,
			RemoteParams: json.RawMessage(`{"domain":"site-a.example.com"}`),
			ParentIndex:  1,
			TriggerOn:    protocol.TriggerOnFailure,
		},
	}
	chainID, tasks, err := st.SubmitTaskChain(ctx, nodeID, false, steps)
	if err != nil || chainID == "" || len(tasks) != 3 {
		t.Fatalf("SubmitTaskChain failed: chainID=%q len=%d err=%v", chainID, len(tasks), err)
	}
	if tasks[0].Status != protocol.TaskStatusPending || tasks[1].Status != protocol.TaskStatusWaiting || tasks[2].Status != protocol.TaskStatusWaiting {
		t.Fatalf("unexpected initial chain statuses: %+v", tasks)
	}

	// Only root task can be polled initially.
	env0, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	if err != nil || env0 == nil || env0.TaskID != tasks[0].TaskID {
		t.Fatalf("expected root task on first poll, got %+v err=%v", env0, err)
	}
	unlocked, err := st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: tasks[0].TaskID, Status: protocol.AckSucceeded})
	if err != nil || !unlocked {
		t.Fatalf("expected AckSucceeded to unlock nginx.reload, unlocked=%v err=%v", unlocked, err)
	}

	// Replay Ack on root still reports unlocked=true while child is PENDING.
	replayedUnlocked, err := st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: tasks[0].TaskID, Status: protocol.AckSucceeded})
	if err != nil || !replayedUnlocked {
		t.Fatalf("expected replayed Ack to report unlocked=true, got %v err=%v", replayedUnlocked, err)
	}

	// Poll -> nginx.reload; Ack DEAD_LETTER -> unlocks cert.rollback!
	env1, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	if err != nil || env1 == nil || env1.TaskID != tasks[1].TaskID {
		t.Fatalf("expected nginx.reload on second poll, got %+v err=%v", env1, err)
	}
	unlockedRB, err := st.AckTask(ctx, nodeID, protocol.AckRequest{
		TaskID:       tasks[1].TaskID,
		Status:       protocol.AckTerminalFailed,
		ErrorCode:    protocol.ErrNginxReloadFailed,
		ErrorMessage: "nginx -t failed",
	})
	if err != nil || !unlockedRB {
		t.Fatalf("expected DEAD_LETTER on nginx.reload to unlock cert.rollback, unlocked=%v err=%v", unlockedRB, err)
	}

	// Poll -> cert.rollback; Ack SUCCEEDED.
	env2, _, err := st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	if err != nil || env2 == nil || env2.TaskID != tasks[2].TaskID {
		t.Fatalf("expected cert.rollback on third poll, got %+v err=%v", env2, err)
	}
	unlockedEnd, err := st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: tasks[2].TaskID, Status: protocol.AckSucceeded})
	if err != nil || unlockedEnd {
		t.Fatalf("expected final task Ack to return unlocked=false, got %v err=%v", unlockedEnd, err)
	}

	// 2. Happy path skips on_failure compensation branch; CancelTask cascades WAITING descendants.
	chainID2, tasks2, err := st.SubmitTaskChain(ctx, nodeID, false, steps)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	_, _ = st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: tasks2[0].TaskID, Status: protocol.AckSucceeded})
	_, _, _ = st.PollNextTask(ctx, nodeID, protocol.NodeCapabilities{CurrentMode: protocol.ModeBurst})
	_, _ = st.AckTask(ctx, nodeID, protocol.AckRequest{TaskID: tasks2[1].TaskID, Status: protocol.AckSucceeded})

	chainList2, err := st.ListChainTasks(ctx, chainID2)
	if err != nil || len(chainList2) != 3 {
		t.Fatalf("ListChainTasks failed: len=%d err=%v", len(chainList2), err)
	}
	if chainList2[2].Status != protocol.TaskStatusCancelled {
		t.Fatalf("expected unused on_failure compensation to be CANCELLED, got %s", chainList2[2].Status)
	}

	// 3. Cancelling root task cascades to all WAITING descendants and scrubs secrets.
	chainID3, tasks3, err := st.SubmitTaskChain(ctx, nodeID, false, steps)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CancelTask(ctx, tasks3[0].TaskID); err != nil {
		t.Fatalf("CancelTask failed: %v", err)
	}
	chainList3, err := st.ListChainTasks(ctx, chainID3)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chainList3 {
		if rec.Status != protocol.TaskStatusCancelled {
			t.Fatalf("expected all tasks in cancelled chain to be CANCELLED, got %s=%s", rec.TaskID, rec.Status)
		}
	}
	if strings.Contains(string(chainList3[0].RemoteParams), `"K"`) {
		t.Fatalf("expected cancelled root task secret scrubbed, got %s", string(chainList3[0].RemoteParams))
	}
}
