package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"romdal/pkg/protocol"
	"romdal/pkg/version"
)

var (
	ErrNotFound            = errors.New("not found")
	ErrConflict            = errors.New("conflict")
	ErrInvalidBootstrapTok = errors.New("invalid or expired bootstrap token")
	ErrNodeRevoked         = errors.New("node is revoked")
)

// Store wraps SQLite (WAL mode) with single-writer serialization to prevent SQLITE_BUSY.
type Store struct {
	db      *sql.DB
	writeMu sync.Mutex
}

// NodeRecord represents a row in the nodes table.
type NodeRecord struct {
	NodeID       string                    `json:"node_id"`
	Hostname     string                    `json:"hostname"`
	TokenHash    string                    `json:"-"`
	Status       protocol.NodeStatus       `json:"status"`
	Capabilities protocol.NodeCapabilities `json:"capabilities"`
	Config       protocol.BootstrapConfig  `json:"config,omitempty"`
	CurrentMode  protocol.NodeMode         `json:"current_mode"`
	AgentVersion string                    `json:"agent_version"`
	LastSeenAt   *time.Time                `json:"last_seen_at,omitempty"`
	CreatedAt    time.Time                 `json:"created_at"`
}

// TaskRecord represents a row in the tasks table.
type TaskRecord struct {
	TaskID       string               `json:"task_id"`
	NodeID       string               `json:"node_id"`
	TaskType     string               `json:"task_type"`
	Priority     int                  `json:"priority"`
	RemoteParams json.RawMessage      `json:"remote_params"`
	Result       json.RawMessage      `json:"result,omitempty"`
	Status       protocol.TaskStatus  `json:"status"`
	ChainID      string               `json:"chain_id,omitempty"`
	ParentTaskID string               `json:"parent_task_id,omitempty"`
	TriggerOn    protocol.TaskTrigger `json:"trigger_on,omitempty"`
	RetryCount   int                  `json:"retry_count"`
	LastError    string               `json:"last_error,omitempty"`
	CreatedAt    time.Time            `json:"created_at"`
	DispatchedAt *time.Time           `json:"dispatched_at,omitempty"`
	AckedAt      *time.Time           `json:"acked_at,omitempty"`
}

// OutboxEvent represents a row in the outbox_events table.
type OutboxEvent struct {
	EventID        string    `json:"event_id"`
	EventType      string    `json:"event_type"`
	PayloadJSON    string    `json:"payload_json"`
	DeliveryStatus string    `json:"delivery_status"`
	RetryCount     int       `json:"retry_count"`
	NextRetryAt    time.Time `json:"next_retry_at"`
	CreatedAt      time.Time `json:"created_at"`
}

// ReleaseRecord represents a row in the releases table.
type ReleaseRecord struct {
	Version      string          `json:"version"`
	BundleURL    string          `json:"bundle_url,omitempty"`
	BundlePath   string          `json:"bundle_path,omitempty"`
	BundleSHA256 string          `json:"bundle_sha256"`
	ManifestJSON json.RawMessage `json:"manifest_json"`
	SignaturePEM string          `json:"signature_pem"`
	CreatedAt    time.Time       `json:"created_at"`
}

// Open opens (or creates) the SQLite database in WAL mode and runs idempotent migrations.
func Open(dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single connection eliminates SQLITE_BUSY under concurrent Go goroutines with WAL.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS nodes (
			node_id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			token_hash TEXT NOT NULL,
			status TEXT NOT NULL,
			capabilities_json TEXT NOT NULL,
			config_json TEXT NOT NULL DEFAULT '{}',
			current_mode TEXT NOT NULL,
			agent_version TEXT NOT NULL DEFAULT '',
			last_seen_at DATETIME,
			created_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS bootstrap_tokens (
			token_hash TEXT PRIMARY KEY,
			action TEXT NOT NULL DEFAULT 'install',
			target_node_id TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '{}',
			config_json TEXT NOT NULL DEFAULT '{}',
			expires_at DATETIME NOT NULL,
			used_at DATETIME,
			created_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS tasks (
			task_id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			task_type TEXT NOT NULL,
			priority INTEGER NOT NULL DEFAULT 0,
			remote_params_json TEXT NOT NULL,
			result_json TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			chain_id TEXT NOT NULL DEFAULT '',
			parent_task_id TEXT NOT NULL DEFAULT '',
			trigger_on TEXT NOT NULL DEFAULT '',
			retry_count INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			dispatched_at DATETIME,
			acked_at DATETIME
		);`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_node_status_prio ON tasks(node_id, status, priority DESC, created_at ASC);`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_chain_id ON tasks(chain_id, created_at ASC);`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_parent_task_id ON tasks(parent_task_id);`,
		`CREATE TABLE IF NOT EXISTS outbox_events (
			event_id TEXT PRIMARY KEY,
			event_type TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			delivery_status TEXT NOT NULL,
			retry_count INTEGER NOT NULL DEFAULT 0,
			next_retry_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events(delivery_status, next_retry_at);`,
		`CREATE TABLE IF NOT EXISTS releases (
			version TEXT PRIMARY KEY,
			bundle_url TEXT NOT NULL DEFAULT '',
			bundle_path TEXT NOT NULL DEFAULT '',
			bundle_sha256 TEXT NOT NULL,
			manifest_json TEXT NOT NULL,
			signature_pem TEXT NOT NULL,
			created_at DATETIME NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate sqlite: %w", err)
		}
	}
	return nil
}

// HashToken returns the hex-encoded SHA-256 hash of a bearer token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GenerateToken generates a 32-byte cryptographically random token (64 hex chars).
func GenerateToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func newID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

// BootstrapTokenRecord represents a row in the bootstrap_tokens table.
type BootstrapTokenRecord struct {
	TokenHash    string                   `json:"-"`
	Action       protocol.BootstrapAction `json:"action"`
	TargetNodeID string                   `json:"target_node_id,omitempty"`
	Tags         map[string]string        `json:"tags,omitempty"`
	Config       protocol.BootstrapConfig `json:"config,omitempty"`
	ExpiresAt    time.Time                `json:"expires_at"`
	UsedAt       *time.Time               `json:"used_at,omitempty"`
	CreatedAt    time.Time                `json:"created_at"`
}

// CreateBootstrapTokenInput configures creation of a one-time bootstrap token.
type CreateBootstrapTokenInput struct {
	Action         protocol.BootstrapAction
	TargetNodeID   string
	Tags           map[string]string
	Config         protocol.BootstrapConfig
	TTL            time.Duration
	RevokeExisting bool
}

// CreateBootstrapToken stores a short-lived one-time install bootstrap token hash.
func (s *Store) CreateBootstrapToken(ctx context.Context, tags map[string]string, ttl time.Duration) (string, time.Time, error) {
	return s.CreateBootstrapTokenWithSpec(ctx, CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Tags:   tags,
		TTL:    ttl,
	})
}

// CreateBootstrapTokenWithSpec stores a short-lived one-time bootstrap token for install, reenroll, revoke, or uninstall.
func (s *Store) CreateBootstrapTokenWithSpec(ctx context.Context, in CreateBootstrapTokenInput) (string, time.Time, error) {
	if in.Action == "" {
		in.Action = protocol.BootstrapActionInstall
	}
	if in.TTL <= 0 {
		in.TTL = 15 * time.Minute
	}
	tok, err := GenerateToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(in.TTL)

	tagsJSON := []byte("{}")
	if in.Tags != nil {
		tagsJSON, err = json.Marshal(in.Tags)
		if err != nil {
			return "", time.Time{}, err
		}
	}
	cfgJSON, err := json.Marshal(in.Config)
	if err != nil {
		return "", time.Time{}, err
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if in.Action == protocol.BootstrapActionReenroll || in.Action == protocol.BootstrapActionRevoke || in.Action == protocol.BootstrapActionUninstall {
		if in.TargetNodeID == "" {
			return "", time.Time{}, ErrNotFound
		}
		var curStatus string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM nodes WHERE node_id = ?`, in.TargetNodeID).Scan(&curStatus); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", time.Time{}, ErrNotFound
			}
			return "", time.Time{}, err
		}
		if in.Action == protocol.BootstrapActionReenroll && in.RevokeExisting {
			if _, err := tx.ExecContext(ctx,
				`UPDATE nodes SET status = ?, token_hash = '' WHERE node_id = ?`,
				string(protocol.NodeStatusRevoked), in.TargetNodeID,
			); err != nil {
				return "", time.Time{}, err
			}
			if curStatus == string(protocol.NodeStatusActive) {
				if err := insertOutboxTx(ctx, tx, "node.revoked", map[string]any{
					"node_id":    in.TargetNodeID,
					"revoked_at": now,
				}, now); err != nil {
					return "", time.Time{}, err
				}
			}
		}
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO bootstrap_tokens (token_hash, action, target_node_id, tags_json, config_json, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		HashToken(tok), string(in.Action), in.TargetNodeID, string(tagsJSON), string(cfgJSON), exp, now,
	)
	if err != nil {
		return "", time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

// InspectBootstrapToken validates a bootstrap token without consuming it.
func (s *Store) InspectBootstrapToken(ctx context.Context, rawToken string, allowedActions ...protocol.BootstrapAction) (*BootstrapTokenRecord, error) {
	if rawToken == "" {
		return nil, ErrInvalidBootstrapTok
	}
	now := time.Now().UTC()
	var (
		rec     BootstrapTokenRecord
		tagsStr string
		cfgStr  string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT token_hash, action, target_node_id, tags_json, config_json, expires_at, created_at
		 FROM bootstrap_tokens
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		HashToken(rawToken), now,
	).Scan(&rec.TokenHash, &rec.Action, &rec.TargetNodeID, &tagsStr, &cfgStr, &rec.ExpiresAt, &rec.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalidBootstrapTok
		}
		return nil, err
	}
	if len(allowedActions) > 0 {
		matched := false
		for _, a := range allowedActions {
			if rec.Action == a {
				matched = true
				break
			}
		}
		if !matched {
			return nil, ErrInvalidBootstrapTok
		}
	}
	if tagsStr != "" {
		_ = json.Unmarshal([]byte(tagsStr), &rec.Tags)
	}
	if cfgStr != "" {
		_ = json.Unmarshal([]byte(cfgStr), &rec.Config)
	}
	return &rec, nil
}

// EnrollNode atomically redeems an install or reenroll bootstrap token, registers or reactivates a node,
// and emits node.enrolled or node.reenrolled outbox event.
func (s *Store) EnrollNode(ctx context.Context, req protocol.EnrollRequest) (string, string, error) {
	now := time.Now().UTC()
	tokHash := HashToken(req.BootstrapToken)

	nodeToken, err := GenerateToken()
	if err != nil {
		return "", "", err
	}
	capsJSON, _ := json.Marshal(req.Capabilities)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		action       protocol.BootstrapAction
		targetNodeID string
		tagsStr      string
		cfgStr       string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT action, target_node_id, tags_json, config_json
		 FROM bootstrap_tokens
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		tokHash, now,
	).Scan(&action, &targetNodeID, &tagsStr, &cfgStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrInvalidBootstrapTok
		}
		return "", "", err
	}
	if action != protocol.BootstrapActionInstall && action != protocol.BootstrapActionReenroll {
		return "", "", ErrInvalidBootstrapTok
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE bootstrap_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		now, tokHash, now,
	)
	if err != nil {
		return "", "", err
	}
	affected, _ := res.RowsAffected()
	if affected != 1 {
		return "", "", ErrInvalidBootstrapTok
	}

	var tags map[string]string
	if tagsStr != "" {
		_ = json.Unmarshal([]byte(tagsStr), &tags)
	}
	var tokenCfg protocol.BootstrapConfig
	if cfgStr != "" {
		_ = json.Unmarshal([]byte(cfgStr), &tokenCfg)
	}

	mode := req.Capabilities.CurrentMode
	if mode == "" {
		mode = protocol.ModeCruise
	}

	if action == protocol.BootstrapActionReenroll {
		var existingCfgStr string
		if err := tx.QueryRowContext(ctx, `SELECT config_json FROM nodes WHERE node_id = ?`, targetNodeID).Scan(&existingCfgStr); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", "", ErrNotFound
			}
			return "", "", err
		}
		var existingCfg protocol.BootstrapConfig
		if existingCfgStr != "" {
			_ = json.Unmarshal([]byte(existingCfgStr), &existingCfg)
		}
		mergedCfg := protocol.MergeBootstrapConfig(existingCfg, tokenCfg)
		mergedCfgJSON, err := json.Marshal(mergedCfg)
		if err != nil {
			return "", "", err
		}

		updRes, err := tx.ExecContext(ctx,
			`UPDATE nodes
			 SET hostname = ?, token_hash = ?, status = ?, capabilities_json = ?, config_json = ?, current_mode = ?, agent_version = ?, last_seen_at = ?
			 WHERE node_id = ?`,
			req.Hostname, HashToken(nodeToken), string(protocol.NodeStatusActive), string(capsJSON), string(mergedCfgJSON), string(mode), req.Capabilities.AgentVersion, now, targetNodeID,
		)
		if err != nil {
			return "", "", err
		}
		if n, _ := updRes.RowsAffected(); n != 1 {
			return "", "", ErrNotFound
		}
		payload := map[string]any{
			"node_id":       targetNodeID,
			"hostname":      req.Hostname,
			"agent_version": req.Capabilities.AgentVersion,
			"reenrolled_at": now,
		}
		if len(tags) > 0 {
			payload["tags"] = tags
		}
		if err := insertOutboxTx(ctx, tx, "node.reenrolled", payload, now); err != nil {
			return "", "", err
		}
		if err := tx.Commit(); err != nil {
			return "", "", err
		}
		return targetNodeID, nodeToken, nil
	}

	tokenCfgJSON, err := json.Marshal(tokenCfg)
	if err != nil {
		return "", "", err
	}
	nodeID := newID("node")
	_, err = tx.ExecContext(ctx,
		`INSERT INTO nodes (node_id, hostname, token_hash, status, capabilities_json, config_json, current_mode, agent_version, last_seen_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nodeID, req.Hostname, HashToken(nodeToken), string(protocol.NodeStatusActive), string(capsJSON), string(tokenCfgJSON), string(mode), req.Capabilities.AgentVersion, now, now,
	)
	if err != nil {
		return "", "", err
	}

	payload := map[string]any{
		"node_id":       nodeID,
		"hostname":      req.Hostname,
		"agent_version": req.Capabilities.AgentVersion,
		"enrolled_at":   now,
	}
	if len(tags) > 0 {
		payload["tags"] = tags
	}
	if err := insertOutboxTx(ctx, tx, "node.enrolled", payload, now); err != nil {
		return "", "", err
	}

	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return nodeID, nodeToken, nil
}

// AuthenticateNode verifies node_id and raw bearer token against ACTIVE nodes.
func (s *Store) AuthenticateNode(ctx context.Context, nodeID, rawToken string) (*NodeRecord, error) {
	var (
		n        NodeRecord
		capsStr  string
		cfgStr   string
		lastSeen sql.NullTime
	)
	row := s.db.QueryRowContext(ctx,
		`SELECT node_id, hostname, token_hash, status, capabilities_json, config_json, current_mode, agent_version, last_seen_at, created_at
		 FROM nodes WHERE node_id = ?`, nodeID)
	err := row.Scan(&n.NodeID, &n.Hostname, &n.TokenHash, &n.Status, &capsStr, &cfgStr, &n.CurrentMode, &n.AgentVersion, &lastSeen, &n.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if n.Status != protocol.NodeStatusActive || n.TokenHash == "" {
		return nil, ErrNodeRevoked
	}
	if n.TokenHash != HashToken(rawToken) {
		return nil, ErrNotFound
	}
	if lastSeen.Valid {
		t := lastSeen.Time
		n.LastSeenAt = &t
	}
	_ = json.Unmarshal([]byte(capsStr), &n.Capabilities)
	if cfgStr != "" {
		_ = json.Unmarshal([]byte(cfgStr), &n.Config)
	}
	return &n, nil
}

// GetNode returns a node by ID.
func (s *Store) GetNode(ctx context.Context, nodeID string) (*NodeRecord, error) {
	var (
		n        NodeRecord
		capsStr  string
		cfgStr   string
		lastSeen sql.NullTime
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT node_id, hostname, token_hash, status, capabilities_json, config_json, current_mode, agent_version, last_seen_at, created_at
		 FROM nodes WHERE node_id = ?`, nodeID).
		Scan(&n.NodeID, &n.Hostname, &n.TokenHash, &n.Status, &capsStr, &cfgStr, &n.CurrentMode, &n.AgentVersion, &lastSeen, &n.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if lastSeen.Valid {
		t := lastSeen.Time
		n.LastSeenAt = &t
	}
	_ = json.Unmarshal([]byte(capsStr), &n.Capabilities)
	if cfgStr != "" {
		_ = json.Unmarshal([]byte(cfgStr), &n.Config)
	}
	return &n, nil
}

// ListNodes returns all registered nodes.
func (s *Store) ListNodes(ctx context.Context) ([]NodeRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT node_id, hostname, status, capabilities_json, config_json, current_mode, agent_version, last_seen_at, created_at
		 FROM nodes ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NodeRecord
	for rows.Next() {
		var (
			n        NodeRecord
			capsStr  string
			cfgStr   string
			lastSeen sql.NullTime
		)
		if err := rows.Scan(&n.NodeID, &n.Hostname, &n.Status, &capsStr, &cfgStr, &n.CurrentMode, &n.AgentVersion, &lastSeen, &n.CreatedAt); err != nil {
			return nil, err
		}
		if lastSeen.Valid {
			t := lastSeen.Time
			n.LastSeenAt = &t
		}
		_ = json.Unmarshal([]byte(capsStr), &n.Capabilities)
		if cfgStr != "" {
			_ = json.Unmarshal([]byte(cfgStr), &n.Config)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// RevokeNodeWithToken immediately revokes nodeID and issues a one-time revoke/uninstall host cleanup token.
func (s *Store) RevokeNodeWithToken(ctx context.Context, nodeID string, action protocol.BootstrapAction, ttl time.Duration) (string, time.Time, error) {
	if action == "" {
		action = protocol.BootstrapActionRevoke
	}
	if action != protocol.BootstrapActionRevoke && action != protocol.BootstrapActionUninstall {
		return "", time.Time{}, fmt.Errorf("invalid revoke action %q", action)
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	tok, err := GenerateToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE nodes SET status = ?, token_hash = '' WHERE node_id = ?`,
		string(protocol.NodeStatusRevoked), nodeID,
	)
	if err != nil {
		return "", time.Time{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", time.Time{}, ErrNotFound
	}
	if err := insertOutboxTx(ctx, tx, "node.revoked", map[string]any{
		"node_id":    nodeID,
		"mode":       string(action),
		"revoked_at": now,
	}, now); err != nil {
		return "", time.Time{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO bootstrap_tokens (token_hash, action, target_node_id, tags_json, config_json, expires_at, created_at)
		 VALUES (?, ?, ?, '{}', '{}', ?, ?)`,
		HashToken(tok), string(action), nodeID, exp, now,
	); err != nil {
		return "", time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

// ConfirmHostRevoke redeems a revoke/uninstall token after host cleanup and emits node.host_revoked or node.uninstalled.
func (s *Store) ConfirmHostRevoke(ctx context.Context, rawToken, hostname string) (string, protocol.BootstrapAction, error) {
	if rawToken == "" {
		return "", "", ErrInvalidBootstrapTok
	}
	now := time.Now().UTC()
	tokHash := HashToken(rawToken)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		action       protocol.BootstrapAction
		targetNodeID string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT action, target_node_id
		 FROM bootstrap_tokens
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? AND action IN (?, ?)`,
		tokHash, now, string(protocol.BootstrapActionRevoke), string(protocol.BootstrapActionUninstall),
	).Scan(&action, &targetNodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrInvalidBootstrapTok
		}
		return "", "", err
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE bootstrap_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`,
		now, tokHash,
	)
	if err != nil {
		return "", "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", "", ErrInvalidBootstrapTok
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET status = ?, token_hash = '' WHERE node_id = ?`,
		string(protocol.NodeStatusRevoked), targetNodeID,
	); err != nil {
		return "", "", err
	}

	eventType := "node.host_revoked"
	if action == protocol.BootstrapActionUninstall {
		eventType = "node.uninstalled"
	}
	if err := insertOutboxTx(ctx, tx, eventType, map[string]any{
		"node_id":      targetNodeID,
		"hostname":     hostname,
		"mode":         string(action),
		"confirmed_at": now,
	}, now); err != nil {
		return "", "", err
	}

	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return targetNodeID, action, nil
}

// SubmitTaskInput carries parameters for transactional task submission.
type SubmitTaskInput struct {
	NodeID       string
	TaskType     string
	Priority     int
	RemoteParams json.RawMessage
	AutoBurst    bool
}

// SubmitChainStepInput defines a single step in an atomic linear/branching task chain.
type SubmitChainStepInput struct {
	TaskType     string
	Priority     int
	RemoteParams json.RawMessage
	ParentIndex  int                  // -1 for root task; >= 0 index of parent step
	TriggerOn    protocol.TaskTrigger // "" for root; TriggerOnSuccess or TriggerOnFailure
}

// SubmitTask inserts a task with a newly generated task_id, optionally inserting a head-of-queue sys.mode(burst).
func (s *Store) SubmitTask(ctx context.Context, in SubmitTaskInput) (*TaskRecord, error) {
	_, tasks, err := s.SubmitTaskChain(ctx, in.NodeID, in.AutoBurst, []SubmitChainStepInput{
		{
			TaskType:     in.TaskType,
			Priority:     in.Priority,
			RemoteParams: in.RemoteParams,
			ParentIndex:  -1,
		},
	})
	if err != nil {
		return nil, err
	}
	return &tasks[0], nil
}

// SubmitTaskChain atomically inserts a root task and optional WAITING child tasks in one transaction.
func (s *Store) SubmitTaskChain(ctx context.Context, nodeID string, autoBurst bool, steps []SubmitChainStepInput) (string, []TaskRecord, error) {
	if len(steps) == 0 {
		return "", nil, fmt.Errorf("task chain must have at least one step")
	}
	now := time.Now().UTC()

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if autoBurst {
		var curMode string
		if err := tx.QueryRowContext(ctx, `SELECT current_mode FROM nodes WHERE node_id = ?`, nodeID).Scan(&curMode); err == nil {
			if curMode == string(protocol.ModeCruise) {
				burstID := newID("task")
				burstParams, _ := json.Marshal(protocol.SysModeParams{Mode: protocol.ModeBurst})
				_, err := tx.ExecContext(ctx,
					`INSERT INTO tasks (task_id, node_id, task_type, priority, remote_params_json, status, created_at)
					 VALUES (?, ?, 'sys.mode', 100, ?, ?, ?)`,
					burstID, nodeID, string(burstParams), string(protocol.TaskStatusPending), now,
				)
				if err != nil {
					return "", nil, err
				}
			}
		}
	}

	var chainID string
	if len(steps) > 1 {
		chainID = newID("chain")
	}
	taskIDs := make([]string, len(steps))
	for i := range steps {
		taskIDs[i] = newID("task")
	}

	for i, step := range steps {
		rawParams := step.RemoteParams
		if len(rawParams) == 0 {
			rawParams = json.RawMessage("{}")
		}
		status := protocol.TaskStatusPending
		parentTaskID := ""
		triggerOn := ""
		if i > 0 {
			if step.ParentIndex < 0 || step.ParentIndex >= i {
				return "", nil, fmt.Errorf("invalid parent index %d for step %d", step.ParentIndex, i)
			}
			status = protocol.TaskStatusWaiting
			parentTaskID = taskIDs[step.ParentIndex]
			triggerOn = string(step.TriggerOn)
		}
		createdAt := now.Add(time.Duration(i) * time.Microsecond)
		_, err = tx.ExecContext(ctx,
			`INSERT INTO tasks (task_id, node_id, task_type, priority, remote_params_json, status, chain_id, parent_task_id, trigger_on, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			taskIDs[i], nodeID, step.TaskType, step.Priority, string(rawParams), string(status), chainID, parentTaskID, triggerOn, createdAt,
		)
		if err != nil {
			return "", nil, err
		}

		evtPayload := map[string]any{
			"task_id":   taskIDs[i],
			"node_id":   nodeID,
			"task_type": step.TaskType,
			"status":    status,
		}
		if chainID != "" {
			evtPayload["chain_id"] = chainID
		}
		if parentTaskID != "" {
			evtPayload["parent_task_id"] = parentTaskID
			evtPayload["trigger_on"] = triggerOn
		}
		if err := insertOutboxTx(ctx, tx, "task.created", evtPayload, now); err != nil {
			return "", nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return "", nil, err
	}

	created := make([]TaskRecord, 0, len(taskIDs))
	for _, id := range taskIDs {
		rec, err := s.GetTask(ctx, id)
		if err != nil {
			return "", nil, err
		}
		created = append(created, *rec)
	}
	return chainID, created, nil
}

const taskSelectCols = `SELECT task_id, node_id, task_type, priority, remote_params_json, result_json, status, chain_id, parent_task_id, trigger_on, retry_count, last_error, created_at, dispatched_at, acked_at FROM tasks`

func scanTask(scanner interface{ Scan(dest ...any) error }) (*TaskRecord, error) {
	var (
		t          TaskRecord
		paramsStr  string
		resultStr  string
		triggerStr string
		dispatched sql.NullTime
		acked      sql.NullTime
	)
	err := scanner.Scan(
		&t.TaskID, &t.NodeID, &t.TaskType, &t.Priority,
		&paramsStr, &resultStr, &t.Status, &t.ChainID, &t.ParentTaskID, &triggerStr,
		&t.RetryCount, &t.LastError,
		&t.CreatedAt, &dispatched, &acked,
	)
	t.TriggerOn = protocol.TaskTrigger(triggerStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.RemoteParams = json.RawMessage(paramsStr)
	if resultStr != "" {
		t.Result = json.RawMessage(resultStr)
	}
	if dispatched.Valid {
		v := dispatched.Time
		t.DispatchedAt = &v
	}
	if acked.Valid {
		v := acked.Time
		t.AckedAt = &v
	}
	return &t, nil
}

// GetTask retrieves a task by task_id.
func (s *Store) GetTask(ctx context.Context, taskID string) (*TaskRecord, error) {
	return scanTask(s.db.QueryRowContext(ctx, taskSelectCols+` WHERE task_id = ?`, taskID))
}

// ListChainTasks returns all tasks belonging to chainID ordered by creation sequence.
func (s *Store) ListChainTasks(ctx context.Context, chainID string) ([]TaskRecord, error) {
	rows, err := s.db.QueryContext(ctx, taskSelectCols+` WHERE chain_id = ? ORDER BY created_at ASC, rowid ASC`, chainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tasks []TaskRecord
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, *t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(tasks) == 0 {
		return nil, ErrNotFound
	}
	return tasks, nil
}

// PollNextTask updates node heartbeat/capabilities and atomically returns the highest-priority
// non-terminal (PENDING or DISPATCHED) task for nodeID.
func (s *Store) PollNextTask(ctx context.Context, nodeID string, caps protocol.NodeCapabilities) (*protocol.TaskEnvelope, protocol.NodeMode, error) {
	now := time.Now().UTC()
	capsJSON, _ := json.Marshal(caps)
	mode := caps.CurrentMode
	if mode == "" {
		mode = protocol.ModeCruise
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx,
		`UPDATE nodes SET capabilities_json = ?, current_mode = ?, agent_version = ?, hostname = ?, last_seen_at = ? WHERE node_id = ?`,
		string(capsJSON), string(mode), caps.AgentVersion, caps.Hostname, now, nodeID,
	)
	if err != nil {
		return nil, "", err
	}

	// Claim highest priority PENDING or hanging DISPATCHED task.
	var (
		taskID     string
		taskType   string
		paramsStr  string
		createdAt  time.Time
	)
	err = tx.QueryRowContext(ctx,
		`SELECT task_id, task_type, remote_params_json, created_at
		 FROM tasks
		 WHERE node_id = ?
		   AND status IN (?, ?)
		 ORDER BY priority DESC, created_at ASC
		 LIMIT 1`,
		nodeID, string(protocol.TaskStatusPending), string(protocol.TaskStatusDispatched),
	).Scan(&taskID, &taskType, &paramsStr, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return nil, "", err
		}
		return nil, mode, nil
	}
	if err != nil {
		return nil, "", err
	}

	_, err = tx.ExecContext(ctx,
		`UPDATE tasks SET status = ?, dispatched_at = ? WHERE task_id = ?`,
		string(protocol.TaskStatusDispatched), now, taskID,
	)
	if err != nil {
		return nil, "", err
	}

	if err := tx.Commit(); err != nil {
		return nil, "", err
	}

	return &protocol.TaskEnvelope{
		TaskID:       taskID,
		TaskType:     taskType,
		RemoteParams: json.RawMessage(paramsStr),
		CreatedAt:    createdAt,
	}, protocol.ModeBurst, nil
}

// AckTask transitions a task according to AckStatus, scrubs secrets on terminal states,
// promotes matching chained follow-up tasks (and cascade-cancels unchosen branches),
// and writes outbox events in the same SQLite transaction.
// It returns unlockedFollowUp=true when a downstream task is active/promoted for immediate execution.
func (s *Store) AckTask(ctx context.Context, nodeID string, req protocol.AckRequest) (bool, error) {
	now := time.Now().UTC()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		taskType   string
		paramsStr  string
		status     protocol.TaskStatus
		retryCount int
	)
	err = tx.QueryRowContext(ctx,
		`SELECT task_type, remote_params_json, status, retry_count FROM tasks WHERE task_id = ? AND node_id = ?`,
		req.TaskID, nodeID,
	).Scan(&taskType, &paramsStr, &status, &retryCount)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}

	// Idempotent if already in terminal ACKED/DEAD_LETTER/CANCELLED state.
	if status == protocol.TaskStatusAcked || status == protocol.TaskStatusDeadLetter || status == protocol.TaskStatusCancelled {
		var pendingChildren int
		_ = tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM tasks WHERE parent_task_id = ? AND status IN (?, ?)`,
			req.TaskID, string(protocol.TaskStatusPending), string(protocol.TaskStatusDispatched),
		).Scan(&pendingChildren)
		return pendingChildren > 0, tx.Commit()
	}

	var nextStatus protocol.TaskStatus
	var eventType string
	switch req.Status {
	case protocol.AckSucceeded:
		nextStatus = protocol.TaskStatusAcked
		eventType = "task.acked"
		if req.Attempts > 1 && req.Attempts-1 > retryCount {
			retryCount = req.Attempts - 1
		}
	case protocol.AckRetrying:
		// Non-terminal progress signal: keep task DISPATCHED so the agent retries on next poll
		// without emitting a webhook (Option A).
		nextStatus = protocol.TaskStatusDispatched
		if req.Attempts > retryCount {
			retryCount = req.Attempts
		} else {
			retryCount++
		}
	case protocol.AckTerminalFailed:
		nextStatus = protocol.TaskStatusDeadLetter
		eventType = "task.dead_letter"
		if req.Attempts > retryCount {
			retryCount = req.Attempts
		} else {
			retryCount++
		}
	default:
		return false, fmt.Errorf("unknown ack status %q", req.Status)
	}

	scrubbedParams := paramsStr
	if nextStatus == protocol.TaskStatusAcked || nextStatus == protocol.TaskStatusDeadLetter || nextStatus == protocol.TaskStatusCancelled {
		scrubbedParams = string(protocol.ScrubSensitiveParams(taskType, json.RawMessage(paramsStr)))
	}

	lastErr := strings.TrimSpace(req.ErrorCode + " " + req.ErrorMessage)
	var ackedAt any
	if nextStatus == protocol.TaskStatusAcked || nextStatus == protocol.TaskStatusDeadLetter {
		ackedAt = now
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE tasks
		 SET status = ?, retry_count = ?, last_error = ?, result_json = ?, remote_params_json = ?, acked_at = ?
		 WHERE task_id = ?`,
		string(nextStatus), retryCount, lastErr, string(req.Result), scrubbedParams, ackedAt, req.TaskID,
	)
	if err != nil {
		return false, err
	}

	if eventType != "" {
		if err := insertOutboxTx(ctx, tx, eventType, map[string]any{
			"task_id":     req.TaskID,
			"node_id":     nodeID,
			"task_type":   taskType,
			"status":      nextStatus,
			"error_code":  req.ErrorCode,
			"error":       req.ErrorMessage,
			"duration_ms": req.DurationMS,
			"acked_at":    now,
		}, now); err != nil {
			return false, err
		}
	}

	unlockedFollowUp := false
	if nextStatus == protocol.TaskStatusAcked || nextStatus == protocol.TaskStatusDeadLetter {
		promoteTrigger := protocol.TriggerOnSuccess
		cancelTrigger := protocol.TriggerOnFailure
		cancelReason := fmt.Sprintf("skipped: parent task %s succeeded", req.TaskID)
		if nextStatus == protocol.TaskStatusDeadLetter {
			promoteTrigger = protocol.TriggerOnFailure
			cancelTrigger = protocol.TriggerOnSuccess
			cancelReason = fmt.Sprintf("skipped: parent task %s failed", req.TaskID)
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE tasks SET status = ? WHERE parent_task_id = ? AND trigger_on = ? AND status = ?`,
			string(protocol.TaskStatusPending), req.TaskID, string(promoteTrigger), string(protocol.TaskStatusWaiting),
		)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			unlockedFollowUp = true
		}
		if err := cascadeCancelWaitingTx(ctx, tx, req.TaskID, string(cancelTrigger), cancelReason, now); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}
	return unlockedFollowUp, nil
}

// CancelTask cancels a WAITING, PENDING, or DISPATCHED task, scrubs sensitive parameters,
// and recursively cancels all WAITING descendant tasks in the chain.
func (s *Store) CancelTask(ctx context.Context, taskID string) error {
	now := time.Now().UTC()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var taskType, paramsStr string
	var status protocol.TaskStatus
	err = tx.QueryRowContext(ctx, `SELECT task_type, remote_params_json, status FROM tasks WHERE task_id = ?`, taskID).
		Scan(&taskType, &paramsStr, &status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if status != protocol.TaskStatusWaiting && status != protocol.TaskStatusPending && status != protocol.TaskStatusDispatched {
		return ErrConflict
	}

	scrubbed := string(protocol.ScrubSensitiveParams(taskType, json.RawMessage(paramsStr)))
	_, err = tx.ExecContext(ctx,
		`UPDATE tasks SET status = ?, remote_params_json = ?, acked_at = ? WHERE task_id = ?`,
		string(protocol.TaskStatusCancelled), scrubbed, now, taskID,
	)
	if err != nil {
		return err
	}
	if err := insertOutboxTx(ctx, tx, "task.cancelled", map[string]any{"task_id": taskID}, now); err != nil {
		return err
	}
	if err := cascadeCancelWaitingTx(ctx, tx, taskID, "", fmt.Sprintf("cancelled: parent task %s cancelled", taskID), now); err != nil {
		return err
	}
	return tx.Commit()
}

func cascadeCancelWaitingTx(ctx context.Context, tx *sql.Tx, rootParentID, firstTriggerFilter, reason string, now time.Time) error {
	type queueItem struct {
		parentID      string
		triggerFilter string
	}
	queue := []queueItem{{parentID: rootParentID, triggerFilter: firstTriggerFilter}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		query := `SELECT task_id, task_type, remote_params_json FROM tasks WHERE parent_task_id = ? AND status = ?`
		args := []any{cur.parentID, string(protocol.TaskStatusWaiting)}
		if cur.triggerFilter != "" {
			query += ` AND trigger_on = ?`
			args = append(args, cur.triggerFilter)
		}

		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		type childRow struct {
			id     string
			tType  string
			params string
		}
		var children []childRow
		for rows.Next() {
			var c childRow
			if err := rows.Scan(&c.id, &c.tType, &c.params); err != nil {
				rows.Close()
				return err
			}
			children = append(children, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, c := range children {
			scrubbed := string(protocol.ScrubSensitiveParams(c.tType, json.RawMessage(c.params)))
			if _, err := tx.ExecContext(ctx,
				`UPDATE tasks SET status = ?, last_error = ?, remote_params_json = ?, acked_at = ? WHERE task_id = ?`,
				string(protocol.TaskStatusCancelled), reason, scrubbed, now, c.id,
			); err != nil {
				return err
			}
			if err := insertOutboxTx(ctx, tx, "task.cancelled", map[string]any{
				"task_id": c.id,
				"reason":  reason,
			}, now); err != nil {
				return err
			}
			queue = append(queue, queueItem{parentID: c.id})
		}
	}
	return nil
}

// UpsertRelease registers a signed release bundle in the releases table.
func (s *Store) UpsertRelease(ctx context.Context, r ReleaseRecord) error {
	now := time.Now().UTC()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO releases (version, bundle_url, bundle_path, bundle_sha256, manifest_json, signature_pem, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(version) DO UPDATE SET
		   bundle_url=excluded.bundle_url,
		   bundle_path=excluded.bundle_path,
		   bundle_sha256=excluded.bundle_sha256,
		   manifest_json=excluded.manifest_json,
		   signature_pem=excluded.signature_pem`,
		r.Version, r.BundleURL, r.BundlePath, r.BundleSHA256, string(r.ManifestJSON), r.SignaturePEM, now,
	)
	return err
}

// GetRelease fetches release metadata by version.
func (s *Store) GetRelease(ctx context.Context, version string) (*ReleaseRecord, error) {
	var (
		r        ReleaseRecord
		manifest string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT version, bundle_url, bundle_path, bundle_sha256, manifest_json, signature_pem, created_at FROM releases WHERE version = ?`,
		version,
	).Scan(&r.Version, &r.BundleURL, &r.BundlePath, &r.BundleSHA256, &manifest, &r.SignaturePEM, &r.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.ManifestJSON = json.RawMessage(manifest)
	return &r, nil
}

// GetLatestRelease returns the release with the highest semantic version.
func (s *Store) GetLatestRelease(ctx context.Context) (*ReleaseRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT version, bundle_url, bundle_path, bundle_sha256, manifest_json, signature_pem, created_at FROM releases`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var best *ReleaseRecord
	for rows.Next() {
		var (
			r        ReleaseRecord
			manifest string
		)
		if err := rows.Scan(&r.Version, &r.BundleURL, &r.BundlePath, &r.BundleSHA256, &manifest, &r.SignaturePEM, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.ManifestJSON = json.RawMessage(manifest)
		if best == nil {
			copyRec := r
			best = &copyRec
			continue
		}
		cmp, err := version.CompareSemVer(r.Version, best.Version)
		if err != nil {
			if r.CreatedAt.After(best.CreatedAt) {
				copyRec := r
				best = &copyRec
			}
			continue
		}
		if cmp > 0 {
			copyRec := r
			best = &copyRec
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if best == nil {
		return nil, ErrNotFound
	}
	return best, nil
}

// FetchPendingOutbox returns outbox events ready for delivery.
func (s *Store) FetchPendingOutbox(ctx context.Context, limit int) ([]OutboxEvent, error) {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx,
		`SELECT event_id, event_type, payload_json, delivery_status, retry_count, next_retry_at, created_at
		 FROM outbox_events
		 WHERE delivery_status = 'PENDING' AND next_retry_at <= ?
		 ORDER BY created_at ASC
		 LIMIT ?`, now, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []OutboxEvent
	for rows.Next() {
		var e OutboxEvent
		if err := rows.Scan(&e.EventID, &e.EventType, &e.PayloadJSON, &e.DeliveryStatus, &e.RetryCount, &e.NextRetryAt, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkOutboxDelivered marks an outbox event as DELIVERED.
func (s *Store) MarkOutboxDelivered(ctx context.Context, eventID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `UPDATE outbox_events SET delivery_status = 'DELIVERED' WHERE event_id = ?`, eventID)
	return err
}

// MarkOutboxRetry schedules an outbox retry or marks it FAILED after maxRetries.
func (s *Store) MarkOutboxRetry(ctx context.Context, eventID string, retryCount int, maxRetries int, nextRetry time.Time) error {
	status := "PENDING"
	if retryCount >= maxRetries {
		status = "FAILED"
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx,
		`UPDATE outbox_events SET delivery_status = ?, retry_count = ?, next_retry_at = ? WHERE event_id = ?`,
		status, retryCount, nextRetry, eventID,
	)
	return err
}

func insertOutboxTx(ctx context.Context, tx *sql.Tx, eventType string, payload any, now time.Time) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO outbox_events (event_id, event_type, payload_json, delivery_status, retry_count, next_retry_at, created_at)
		 VALUES (?, ?, ?, 'PENDING', 0, ?, ?)`,
		newID("evt"), eventType, string(b), now, now,
	)
	return err
}
