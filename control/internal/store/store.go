package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	ErrInvalidNodeCreds    = errors.New("invalid existing node credentials")
	ErrNodeRevoked         = errors.New("node is revoked")
	ErrNodeInactive        = errors.New("node is inactive")
)

// NodeInactiveAfter returns the inactivity threshold for a node:
// 2 * (cruise_interval + cruise_jitter), defaulting to 2h10m.
func NodeInactiveAfter(cfg protocol.BootstrapConfig) time.Duration {
	interval := time.Hour
	if d, err := time.ParseDuration(cfg.CruiseInterval); err == nil && d > 0 {
		interval = d
	}
	jitter := 5 * time.Minute
	if d, err := time.ParseDuration(cfg.CruiseJitter); err == nil && d > 0 {
		jitter = d
	}
	return 2 * (interval + jitter)
}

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
	TaskID       string              `json:"task_id"`
	NodeID       string              `json:"node_id"`
	TaskType     string              `json:"task_type"`
	Priority     int                 `json:"priority"`
	RemoteParams json.RawMessage     `json:"remote_params"`
	Result       json.RawMessage     `json:"result,omitempty"`
	Status       protocol.TaskStatus `json:"status"`
	RetryCount   int                 `json:"retry_count"`
	LastError    string              `json:"last_error,omitempty"`
	CreatedAt    time.Time           `json:"created_at"`
	DispatchedAt *time.Time          `json:"dispatched_at,omitempty"`
	AckedAt      *time.Time          `json:"acked_at,omitempty"`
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
			retry_count INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			dispatched_at DATETIME,
			acked_at DATETIME
		);`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_node_status_prio ON tasks(node_id, status, priority DESC, created_at ASC);`,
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
	Action       protocol.BootstrapAction
	TargetNodeID string
	Tags         map[string]string
	Config       protocol.BootstrapConfig
	TTL          time.Duration
}

// CreateBootstrapToken stores a short-lived one-time install bootstrap token hash.
func (s *Store) CreateBootstrapToken(ctx context.Context, tags map[string]string, ttl time.Duration) (string, time.Time, error) {
	return s.CreateBootstrapTokenWithSpec(ctx, CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Tags:   tags,
		TTL:    ttl,
	})
}

// CreateBootstrapTokenWithSpec stores a short-lived one-time bootstrap token for install or revoke.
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

	if in.Action == protocol.BootstrapActionRevoke {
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

// EnrollNode atomically redeems an install bootstrap token, either registering a new node
// or performing an authenticated incremental merge onto an existing active node (reusing its node_id).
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
		action  protocol.BootstrapAction
		tagsStr string
		cfgStr  string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT action, tags_json, config_json
		 FROM bootstrap_tokens
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		tokHash, now,
	).Scan(&action, &tagsStr, &cfgStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrInvalidBootstrapTok
		}
		return "", "", err
	}
	if action != protocol.BootstrapActionInstall {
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

	incremental := req.ExistingNodeID != "" || req.ExistingNodeToken != ""
	if incremental {
		if req.ExistingNodeID == "" || req.ExistingNodeToken == "" {
			return "", "", ErrInvalidNodeCreds
		}
		var (
			existingStatus string
			existingHash   string
			existingCfgStr string
		)
		if err := tx.QueryRowContext(ctx,
			`SELECT status, token_hash, config_json FROM nodes WHERE node_id = ?`,
			req.ExistingNodeID,
		).Scan(&existingStatus, &existingHash, &existingCfgStr); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", "", ErrInvalidNodeCreds
			}
			return "", "", err
		}
		if existingStatus == string(protocol.NodeStatusRevoked) || existingHash == "" {
			return "", "", ErrNodeRevoked
		}
		providedHash := HashToken(req.ExistingNodeToken)
		if subtle.ConstantTimeCompare([]byte(existingHash), []byte(providedHash)) != 1 {
			return "", "", ErrInvalidNodeCreds
		}

		var existingCfg protocol.BootstrapConfig
		if existingCfgStr != "" {
			_ = json.Unmarshal([]byte(existingCfgStr), &existingCfg)
		}
		mergedCfg, err := protocol.MergeBootstrapConfigIncremental(existingCfg, tokenCfg)
		if err != nil {
			return "", "", err
		}
		mergedCfgJSON, err := json.Marshal(mergedCfg)
		if err != nil {
			return "", "", err
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE bootstrap_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
			now, tokHash, now,
		)
		if err != nil {
			return "", "", err
		}
		if affected, _ := res.RowsAffected(); affected != 1 {
			return "", "", ErrInvalidBootstrapTok
		}

		updRes, err := tx.ExecContext(ctx,
			`UPDATE nodes
			 SET hostname = ?, token_hash = ?, status = ?, capabilities_json = ?, config_json = ?, current_mode = ?, agent_version = ?, last_seen_at = ?
			 WHERE node_id = ?`,
			req.Hostname, HashToken(nodeToken), string(protocol.NodeStatusActive), string(capsJSON), string(mergedCfgJSON), string(mode), req.Capabilities.AgentVersion, now, req.ExistingNodeID,
		)
		if err != nil {
			return "", "", err
		}
		if n, _ := updRes.RowsAffected(); n != 1 {
			return "", "", ErrNotFound
		}
		payload := map[string]any{
			"node_id":       req.ExistingNodeID,
			"hostname":      req.Hostname,
			"agent_version": req.Capabilities.AgentVersion,
			"incremental":   true,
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
		return req.ExistingNodeID, nodeToken, nil
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE bootstrap_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		now, tokHash, now,
	)
	if err != nil {
		return "", "", err
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return "", "", ErrInvalidBootstrapTok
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

// AuthenticateNode verifies node_id and raw bearer token against ACTIVE or INACTIVE nodes.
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
	if (n.Status != protocol.NodeStatusActive && n.Status != protocol.NodeStatusInactive) || n.TokenHash == "" {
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

// MarkInactiveNodes transitions ACTIVE nodes that have not polled within their
// 2*(cruise_interval + cruise_jitter) window to INACTIVE and emits node.inactive outbox events.
func (s *Store) MarkInactiveNodes(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx,
		`SELECT node_id, hostname, config_json, last_seen_at, created_at
		 FROM nodes WHERE status = ?`,
		string(protocol.NodeStatusActive),
	)
	if err != nil {
		return 0, err
	}

	type candidate struct {
		nodeID    string
		hostname  string
		cfgStr    string
		lastSeen  sql.NullTime
		createdAt time.Time
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.nodeID, &c.hostname, &c.cfgStr, &c.lastSeen, &c.createdAt); err != nil {
			_ = rows.Close()
			return 0, err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	marked := 0
	for _, c := range candidates {
		var cfg protocol.BootstrapConfig
		if c.cfgStr != "" {
			_ = json.Unmarshal([]byte(c.cfgStr), &cfg)
		}
		threshold := NodeInactiveAfter(cfg)
		refTime := c.createdAt.UTC()
		if c.lastSeen.Valid {
			refTime = c.lastSeen.Time.UTC()
		}
		if now.Sub(refTime) < threshold {
			continue
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE nodes SET status = ? WHERE node_id = ? AND status = ?`,
			string(protocol.NodeStatusInactive), c.nodeID, string(protocol.NodeStatusActive),
		)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			continue
		}
		payload := map[string]any{
			"node_id":     c.nodeID,
			"hostname":    c.hostname,
			"inactive_at": now,
		}
		if c.lastSeen.Valid {
			payload["last_seen_at"] = c.lastSeen.Time.UTC()
		}
		if err := insertOutboxTx(ctx, tx, "node.inactive", payload, time.Now().UTC()); err != nil {
			return 0, err
		}
		marked++
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return marked, nil
}

// RevokeNodeWithToken immediately revokes nodeID and issues a one-time revoke host uninstall token.
func (s *Store) RevokeNodeWithToken(ctx context.Context, nodeID string, ttl time.Duration) (string, time.Time, error) {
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
		"revoked_at": now,
	}, now); err != nil {
		return "", time.Time{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO bootstrap_tokens (token_hash, action, target_node_id, tags_json, config_json, expires_at, created_at)
		 VALUES (?, ?, ?, '{}', '{}', ?, ?)`,
		HashToken(tok), string(protocol.BootstrapActionRevoke), nodeID, exp, now,
	); err != nil {
		return "", time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

// ConfirmHostRevoke redeems a revoke token after host uninstallation and emits node.uninstalled.
func (s *Store) ConfirmHostRevoke(ctx context.Context, rawToken, hostname string) (string, error) {
	if rawToken == "" {
		return "", ErrInvalidBootstrapTok
	}
	now := time.Now().UTC()
	tokHash := HashToken(rawToken)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var targetNodeID string
	err = tx.QueryRowContext(ctx,
		`SELECT target_node_id
		 FROM bootstrap_tokens
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? AND action = ?`,
		tokHash, now, string(protocol.BootstrapActionRevoke),
	).Scan(&targetNodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrInvalidBootstrapTok
		}
		return "", err
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE bootstrap_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`,
		now, tokHash,
	)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", ErrInvalidBootstrapTok
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET status = ?, token_hash = '' WHERE node_id = ?`,
		string(protocol.NodeStatusRevoked), targetNodeID,
	); err != nil {
		return "", err
	}

	if err := insertOutboxTx(ctx, tx, "node.uninstalled", map[string]any{
		"node_id":      targetNodeID,
		"hostname":     hostname,
		"confirmed_at": now,
	}, now); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	return targetNodeID, nil
}

// SubmitTaskInput carries parameters for transactional task submission.
type SubmitTaskInput struct {
	NodeID       string
	TaskType     string
	Priority     int
	RemoteParams json.RawMessage
	AutoBurst    bool
}

// SubmitTask inserts a task with a newly generated task_id, optionally inserting a head-of-queue sys.mode(burst).
func (s *Store) SubmitTask(ctx context.Context, in SubmitTaskInput) (*TaskRecord, error) {
	now := time.Now().UTC()

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if in.AutoBurst {
		var curMode string
		if err := tx.QueryRowContext(ctx, `SELECT current_mode FROM nodes WHERE node_id = ?`, in.NodeID).Scan(&curMode); err == nil {
			if curMode == string(protocol.ModeCruise) {
				burstID := newID("task")
				burstParams, _ := json.Marshal(protocol.SysModeParams{Mode: protocol.ModeBurst})
				_, err := tx.ExecContext(ctx,
					`INSERT INTO tasks (task_id, node_id, task_type, priority, remote_params_json, status, created_at)
					 VALUES (?, ?, 'sys.mode', 100, ?, ?, ?)`,
					burstID, in.NodeID, string(burstParams), string(protocol.TaskStatusPending), now,
				)
				if err != nil {
					return nil, err
				}
			}
		}
	}

	taskID := newID("task")
	rawParams := in.RemoteParams
	if len(rawParams) == 0 {
		rawParams = json.RawMessage("{}")
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO tasks (task_id, node_id, task_type, priority, remote_params_json, status, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		taskID, in.NodeID, in.TaskType, in.Priority, string(rawParams), string(protocol.TaskStatusPending), now,
	)
	if err != nil {
		return nil, err
	}

	if err := insertOutboxTx(ctx, tx, "task.created", map[string]any{
		"task_id":   taskID,
		"node_id":   in.NodeID,
		"task_type": in.TaskType,
		"status":    protocol.TaskStatusPending,
	}, now); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return s.GetTask(ctx, taskID)
}

const taskSelectCols = `SELECT task_id, node_id, task_type, priority, remote_params_json, result_json, status, retry_count, last_error, created_at, dispatched_at, acked_at FROM tasks`

func scanTask(scanner interface{ Scan(dest ...any) error }) (*TaskRecord, error) {
	var (
		t          TaskRecord
		paramsStr  string
		resultStr  string
		dispatched sql.NullTime
		acked      sql.NullTime
	)
	err := scanner.Scan(
		&t.TaskID, &t.NodeID, &t.TaskType, &t.Priority,
		&paramsStr, &resultStr, &t.Status,
		&t.RetryCount, &t.LastError,
		&t.CreatedAt, &dispatched, &acked,
	)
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

	var prevStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM nodes WHERE node_id = ?`, nodeID).Scan(&prevStatus); err != nil {
		return nil, "", err
	}

	updRes, err := tx.ExecContext(ctx,
		`UPDATE nodes
		 SET status = ?, capabilities_json = ?, current_mode = ?, agent_version = ?, hostname = ?, last_seen_at = ?
		 WHERE node_id = ? AND status IN (?, ?)`,
		string(protocol.NodeStatusActive), string(capsJSON), string(mode), caps.AgentVersion, caps.Hostname, now,
		nodeID, string(protocol.NodeStatusActive), string(protocol.NodeStatusInactive),
	)
	if err != nil {
		return nil, "", err
	}
	if prevStatus == string(protocol.NodeStatusInactive) {
		if affected, _ := updRes.RowsAffected(); affected == 1 {
			if err := insertOutboxTx(ctx, tx, "node.active", map[string]any{
				"node_id":       nodeID,
				"hostname":      caps.Hostname,
				"agent_version": caps.AgentVersion,
				"recovered_at":  now,
			}, now); err != nil {
				return nil, "", err
			}
		}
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
// and writes outbox events in the same SQLite transaction.
func (s *Store) AckTask(ctx context.Context, nodeID string, req protocol.AckRequest) error {
	now := time.Now().UTC()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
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
			return ErrNotFound
		}
		return err
	}

	// Idempotent if already in terminal ACKED/DEAD_LETTER/CANCELLED state.
	if status == protocol.TaskStatusAcked || status == protocol.TaskStatusDeadLetter || status == protocol.TaskStatusCancelled {
		return tx.Commit()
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
		return fmt.Errorf("unknown ack status %q", req.Status)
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
		return err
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
			return err
		}
	}

	return tx.Commit()
}

// CancelTask cancels a PENDING or DISPATCHED task and scrubs sensitive parameters.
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
	if status != protocol.TaskStatusPending && status != protocol.TaskStatusDispatched {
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
	return tx.Commit()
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
