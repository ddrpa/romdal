package northbound

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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
	nodeB := enroll("web-b", []string{protocol.ActionCertChallengeMount, protocol.ActionNginxReload}, []string{"other.example.net"})
	nodeNginxOnly := enroll("web-nginx", []string{protocol.ActionNginxReload}, []string{"www.example.com"})
	nodeRevoked := enroll("web-revoked", []string{protocol.ActionCertDeploy}, []string{"www.example.com"})
	if _, _, err := st.RevokeNodeWithToken(ctx, nodeRevoked, protocol.BootstrapActionRevoke, time.Minute); err != nil {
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
	recNginx := doGet("/api/v1/nodes?action=nginx.reload")
	if recNginx.Code != http.StatusOK {
		t.Fatalf("GET ?action=nginx.reload failed: %d", recNginx.Code)
	}
	var nginxResp struct {
		Nodes []store.NodeRecord `json:"nodes"`
	}
	_ = json.Unmarshal(recNginx.Body.Bytes(), &nginxResp)
	gotNginxIDs := make(map[string]bool, len(nginxResp.Nodes))
	for _, n := range nginxResp.Nodes {
		gotNginxIDs[n.NodeID] = true
	}
	if len(gotNginxIDs) != 2 || !gotNginxIDs[nodeB] || !gotNginxIDs[nodeNginxOnly] {
		t.Fatalf("expected [web-b, web-nginx], got %+v", nginxResp.Nodes)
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

func TestNorthboundTaskChainSubmitAndQuery(t *testing.T) {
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
			EnabledActions: []string{protocol.ActionCertDeploy, protocol.ActionCertRollback, protocol.ActionNginxReload},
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
		"remote_params": {"domain":"www.example.com","fullchain_pem":"c","private_key_pem":"k"},
		"on_success": {
			"task_type": "nginx.reload",
			"on_failure": {
				"task_type": "cert.rollback",
				"remote_params": {"domain":"www.example.com"}
			}
		}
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
		ChainID string             `json:"chain_id"`
		Task    store.TaskRecord   `json:"task"`
		Tasks   []store.TaskRecord `json:"tasks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &submitResp); err != nil {
		t.Fatal(err)
	}
	if submitResp.ChainID == "" || len(submitResp.Tasks) != 3 || !strings.HasPrefix(submitResp.ChainID, "chain-") {
		t.Fatalf("unexpected chain submit response: %+v", submitResp)
	}

	// Query GET /api/v1/task-chains/{chain_id}.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/task-chains/"+submitResp.ChainID, nil)
	getReq.Header.Set("Authorization", "Bearer secret-admin")
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/task-chains failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var chainResp struct {
		ChainID string             `json:"chain_id"`
		Tasks   []store.TaskRecord `json:"tasks"`
	}
	_ = json.Unmarshal(getRec.Body.Bytes(), &chainResp)
	if chainResp.ChainID != submitResp.ChainID || len(chainResp.Tasks) != 3 {
		t.Fatalf("unexpected GET task-chains response: %+v", chainResp)
	}
}
