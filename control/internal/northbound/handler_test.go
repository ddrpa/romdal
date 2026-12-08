package northbound

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"romdal/control/internal/scheduler"
	"romdal/control/internal/store"
	"romdal/pkg/protocol"
)

func TestListNodesByDomain(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "romdal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	enroll := func(hostname string, enabled []string, domains []string) string {
		tok, _, err := st.CreateBootstrapTokenWithSpec(ctx, store.CreateBootstrapTokenInput{
			Action: protocol.BootstrapActionInstall,
			Config: protocol.BootstrapConfig{
				EnabledActions: enabled,
				Policies: map[string]any{
					"site": map[string]any{"cert": []map[string]any{{"domains": domains}}},
				},
			},
			TTL: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
			BootstrapToken: tok,
			Hostname:       hostname,
			Capabilities: protocol.NodeCapabilities{
				EnabledActions: enabled,
				Resources:      map[string][]string{"cert": domains},
				AgentVersion:   "0.2.0",
				CurrentMode:    protocol.ModeCruise,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return nodeID
	}

	nodeA := enroll("web-a", []string{protocol.ActionCertDeploy}, []string{"www.example.com", "*.wild.example.com"})
	nodeB := enroll("web-b", []string{protocol.ActionCertChallengeMount, "custom.noop"}, []string{"other.example.net"})
	nodeCustomOnly := enroll("web-custom", []string{"custom.noop"}, []string{"www.example.com"})
	nodeRevoked := enroll("web-revoked", []string{protocol.ActionCertDeploy}, []string{"www.example.com"})
	if _, _, err := st.RevokeNodeWithToken(ctx, nodeRevoked, time.Minute); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(st, scheduler.New(st), "secret-admin")
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	doGet := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer secret-admin")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Without ?domain, returns all 4 nodes.
	recAll := doGet("/api/v1/nodes")
	if recAll.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes failed: %d %s", recAll.Code, recAll.Body.String())
	}
	var allResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recAll.Body.Bytes(), &allResp)
	if len(allResp.Nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(allResp.Nodes))
	}

	// 2. Exact match excludes revoked node.
	recExact := doGet("/api/v1/nodes?domain=WWW.Example.COM.")
	if recExact.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes?domain=... failed: %d %s", recExact.Code, recExact.Body.String())
	}
	var exactResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recExact.Body.Bytes(), &exactResp)
	if len(exactResp.Nodes) != 1 || exactResp.Nodes[0].NodeID != nodeA {
		t.Fatalf("expected only [%s], got %+v", nodeA, exactResp.Nodes)
	}

	// 3. Wildcard match.
	recWild := doGet("/api/v1/nodes?domain=api.wild.example.com")
	if recWild.Code != http.StatusOK {
		t.Fatalf("GET wildcard failed: %d %s", recWild.Code, recWild.Body.String())
	}
	var wildResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recWild.Body.Bytes(), &wildResp)
	if len(wildResp.Nodes) != 1 || wildResp.Nodes[0].NodeID != nodeA {
		t.Fatalf("expected [%s] for wildcard match, got %+v", nodeA, wildResp.Nodes)
	}

	// 4. Non-matching domain returns empty array (not null) and different domain hits nodeB.
	recOther := doGet("/api/v1/nodes?domain=other.example.net")
	var otherResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recOther.Body.Bytes(), &otherResp)
	if len(otherResp.Nodes) != 1 || otherResp.Nodes[0].NodeID != nodeB {
		t.Fatalf("expected [%s], got %+v", nodeB, otherResp.Nodes)
	}

	recNone := doGet("/api/v1/nodes?domain=none.example.org")
	if recNone.Code != http.StatusOK || string(recNone.Body.Bytes()) == "" {
		t.Fatalf("unexpected empty result: %d %s", recNone.Code, recNone.Body.String())
	}
	var noneResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recNone.Body.Bytes(), &noneResp)
	if noneResp.Nodes == nil || len(noneResp.Nodes) != 0 {
		t.Fatalf("expected empty non-nil slice, got %+v", noneResp.Nodes)
	}

	// 5. Invalid domain query returns 400.
	recBad := doGet("/api/v1/nodes?domain=*.com")
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid domain query, got %d %s", recBad.Code, recBad.Body.String())
	}

	// 6. ?action= filtering (exact business action, sys.* matching all active, composable with ?domain=, invalid -> 400).
	recCustom := doGet("/api/v1/nodes?action=custom.noop")
	if recCustom.Code != http.StatusOK {
		t.Fatalf("GET ?action=custom.noop failed: %d", recCustom.Code)
	}
	var customResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recCustom.Body.Bytes(), &customResp)
	gotCustomIDs := make(map[string]bool, len(customResp.Nodes))
	for _, n := range customResp.Nodes {
		gotCustomIDs[n.NodeID] = true
	}
	if len(gotCustomIDs) != 2 || !gotCustomIDs[nodeB] || !gotCustomIDs[nodeCustomOnly] {
		t.Fatalf("expected [web-b, web-custom], got %+v", customResp.Nodes)
	}

	recSys := doGet("/api/v1/nodes?action=sys.mode")
	if recSys.Code != http.StatusOK {
		t.Fatalf("GET ?action=sys.mode failed: %d", recSys.Code)
	}
	var sysResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recSys.Body.Bytes(), &sysResp)
	if len(sysResp.Nodes) != 3 {
		t.Fatalf("expected 3 active nodes for sys.mode, got %d", len(sysResp.Nodes))
	}

	recCombined := doGet("/api/v1/nodes?domain=www.example.com&action=cert.deploy")
	var combinedResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recCombined.Body.Bytes(), &combinedResp)
	if len(combinedResp.Nodes) != 1 || combinedResp.Nodes[0].NodeID != nodeA {
		t.Fatalf("expected [%s] for combined domain+action, got %+v", nodeA, combinedResp.Nodes)
	}

	recBadAction := doGet("/api/v1/nodes?action=cert")
	if recBadAction.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bare module action query, got %d %s", recBadAction.Code, recBadAction.Body.String())
	}
}

func TestNorthboundSubmitAndQueryTask(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "romdal.db"))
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
		Hostname:       "web-nb",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{protocol.ActionCertChallengeMount, protocol.ActionCertDeploy, protocol.ActionCertChallengeCleanup},
			Resources:      map[string][]string{"cert": {"www.example.com"}},
			CurrentMode:    protocol.ModeCruise,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(st, scheduler.New(st), "secret-admin")
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	body := `{
		"node_id": "` + nodeID + `",
		"task_type": "cert.deploy",
		"auto_burst": true,
		"remote_params": {"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer secret-admin")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/tasks failed: %d %s", rec.Code, rec.Body.String())
	}
	var submitResp struct {
		Task store.TaskRecord `json:"task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &submitResp); err != nil {
		t.Fatal(err)
	}
	if submitResp.Task.TaskID == "" || submitResp.Task.TaskType != protocol.ActionCertDeploy {
		t.Fatalf("unexpected task submit response: %+v", submitResp)
	}

	// Query GET /api/v1/tasks/{task_id}.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/tasks/"+submitResp.Task.TaskID, nil)
	getReq.Header.Set("Authorization", "Bearer secret-admin")
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/tasks failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var taskResp store.TaskRecord
	if err := json.Unmarshal(getRec.Body.Bytes(), &taskResp); err != nil {
		t.Fatal(err)
	}
	if taskResp.TaskID != submitResp.Task.TaskID || taskResp.Status != protocol.TaskStatusPending {
		t.Fatalf("unexpected GET task response: %+v", taskResp)
	}

	// Submit cert.challenge.mount then cert.challenge.cleanup referencing its task_id.
	mountBody := `{
		"node_id": "` + nodeID + `",
		"task_type": "cert.challenge.mount",
		"remote_params": {"domain":"www.example.com","file_name":"tok12345","token_body":"abc"}
	}`
	mReq := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewReader([]byte(mountBody)))
	mReq.Header.Set("Authorization", "Bearer secret-admin")
	mReq.Header.Set("Content-Type", "application/json")
	mRec := httptest.NewRecorder()
	mux.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusCreated {
		t.Fatalf("POST mount failed: %d %s", mRec.Code, mRec.Body.String())
	}
	var mountResp struct {
		Task store.TaskRecord `json:"task"`
	}
	_ = json.Unmarshal(mRec.Body.Bytes(), &mountResp)

	cleanBody := `{
		"node_id": "` + nodeID + `",
		"task_type": "cert.challenge.cleanup",
		"remote_params": {"mount_task_id":"` + mountResp.Task.TaskID + `"}
	}`
	cReq := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewReader([]byte(cleanBody)))
	cReq.Header.Set("Authorization", "Bearer secret-admin")
	cReq.Header.Set("Content-Type", "application/json")
	cRec := httptest.NewRecorder()
	mux.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("POST cleanup failed: %d %s", cRec.Code, cRec.Body.String())
	}

	badCleanBody := `{
		"node_id": "` + nodeID + `",
		"task_type": "cert.challenge.cleanup",
		"remote_params": {"mount_task_id":"task-missing"}
	}`
	bcReq := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewReader([]byte(badCleanBody)))
	bcReq.Header.Set("Authorization", "Bearer secret-admin")
	bcReq.Header.Set("Content-Type", "application/json")
	bcRec := httptest.NewRecorder()
	mux.ServeHTTP(bcRec, bcReq)
	if bcRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for unknown mount_task_id, got %d %s", bcRec.Code, bcRec.Body.String())
	}
}

func TestNorthboundInactiveNodeRejected(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "romdal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	tok, _, err := st.CreateBootstrapTokenWithSpec(ctx, store.CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{protocol.ActionCertDeploy},
			Policies: map[string]any{
				"site": map[string]any{"cert": []map[string]any{{"domains": []string{"www.example.com"}}}},
			},
		},
		TTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: tok,
		Hostname:       "web-inactive",
		Capabilities: protocol.NodeCapabilities{
			EnabledActions: []string{protocol.ActionCertDeploy},
			Resources:      map[string][]string{"cert": {"www.example.com"}},
			AgentVersion:   "0.2.0",
			CurrentMode:    protocol.ModeCruise,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if marked, err := st.MarkInactiveNodes(ctx, time.Now().UTC().Add(3*time.Hour)); err != nil || marked != 1 {
		t.Fatalf("MarkInactiveNodes failed: marked=%d err=%v", marked, err)
	}

	h := NewHandler(st, scheduler.New(st), "secret-admin")
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. Domain discovery excludes INACTIVE node.
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/nodes?domain=www.example.com", nil)
	listReq.Header.Set("Authorization", "Bearer secret-admin")
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes?domain=... failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.Nodes) != 0 {
		t.Fatalf("expected 0 active nodes for domain, got %+v", listResp.Nodes)
	}

	// 2. GET /api/v1/nodes/{node_id} shows INACTIVE status.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+nodeID, nil)
	getReq.Header.Set("Authorization", "Bearer secret-admin")
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes/{id} failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var gotNode store.NodeRecord
	_ = json.Unmarshal(getRec.Body.Bytes(), &gotNode)
	if gotNode.Status != protocol.NodeStatusInactive {
		t.Fatalf("expected INACTIVE status, got %s", gotNode.Status)
	}

	// 3. POST /api/v1/tasks returns 409 Conflict for INACTIVE node.
	taskReq := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewReader([]byte(`{
		"node_id": "`+nodeID+`",
		"task_type": "cert.deploy",
		"remote_params": {"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"}
	}`)))
	taskReq.Header.Set("Authorization", "Bearer secret-admin")
	taskReq.Header.Set("Content-Type", "application/json")
	taskRec := httptest.NewRecorder()
	mux.ServeHTTP(taskRec, taskReq)
	if taskRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for INACTIVE node, got %d %s", taskRec.Code, taskRec.Body.String())
	}
}

func TestNorthboundCreateReleaseValidation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "romdal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	h := NewHandler(st, scheduler.New(st), "secret-admin")
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	doPost := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/releases", bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer secret-admin")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Valid local bundle_path succeeds.
	okRec := doPost(`{
		"version": "0.2.0",
		"bundle_path": "/var/lib/romdal-control/releases/romdal-bundle-v0.2.0.tar.gz",
		"bundle_sha256": "deadbeef",
		"manifest_json": {"version":"0.2.0"},
		"signature_pem": "-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----"
	}`)
	if okRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d %s", okRec.Code, okRec.Body.String())
	}

	// 2. Missing bundle_path is rejected with 400.
	missingPathRec := doPost(`{
		"version": "0.2.1",
		"bundle_sha256": "deadbeef",
		"manifest_json": {"version":"0.2.1"},
		"signature_pem": "-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----"
	}`)
	if missingPathRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for missing bundle_path, got %d %s", missingPathRec.Code, missingPathRec.Body.String())
	}

	// 3. Legacy/removed bundle_url field is rejected with 400.
	legacyURLRec := doPost(`{
		"version": "0.2.2",
		"bundle_url": "https://artifacts.example.com/romdal-bundle-v0.2.2.tar.gz",
		"bundle_path": "/var/lib/romdal-control/releases/romdal-bundle-v0.2.2.tar.gz",
		"bundle_sha256": "deadbeef",
		"manifest_json": {"version":"0.2.2"},
		"signature_pem": "-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----"
	}`)
	if legacyURLRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for removed bundle_url field, got %d %s", legacyURLRec.Code, legacyURLRec.Body.String())
	}
}
