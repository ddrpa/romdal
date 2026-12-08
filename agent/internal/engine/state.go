package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"romdal/pkg/protocol"
)

// Credentials holds the node's identity and Bearer token in identity/credentials.json (0600).
type Credentials struct {
	NodeID     string `json:"node_id"`
	NodeToken  string `json:"node_token"`
	ControlURL string `json:"control_url"`
}

// JournalRecord caches a completed task's Ack payload for 7-day idempotent re-acknowledgement.
type JournalRecord struct {
	TaskID      string             `json:"task_id"`
	Ack         protocol.AckRequest `json:"ack"`
	CompletedAt time.Time          `json:"completed_at"`
}

// AgentState is the local persistent state snapshot stored in state.db (0600).
type AgentState struct {
	Mode            protocol.NodeMode        `json:"mode"`
	NextPollAt      time.Time                `json:"next_poll_at,omitempty"`
	BurstExpiresAt  time.Time                `json:"burst_expires_at,omitempty"`
	ExecutedJournal map[string]JournalRecord `json:"executed_journal,omitempty"`
	FailureCounts   map[string]int           `json:"failure_counts,omitempty"`
}

func credentialsPath(stateDir string) string {
	return filepath.Join(stateDir, "identity", "credentials.json")
}

func statePath(stateDir string) string {
	return filepath.Join(stateDir, "state.db")
}

// LoadCredentials reads identity/credentials.json.
func LoadCredentials(stateDir string) (Credentials, error) {
	p := credentialsPath(stateDir)
	b, err := os.ReadFile(p)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil {
		return Credentials{}, fmt.Errorf("parse credentials: %w", err)
	}
	if c.NodeID == "" || c.NodeToken == "" {
		return Credentials{}, fmt.Errorf("credentials missing node_id or node_token")
	}
	return c, nil
}

// SaveCredentials atomically writes identity/credentials.json with 0600 permissions.
func SaveCredentials(stateDir string, c Credentials) error {
	p := credentialsPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(p, b, 0600)
}

// LoadState reads state.db, returning a default cruise state if absent.
func LoadState(stateDir string) (AgentState, error) {
	p := statePath(stateDir)
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return AgentState{
				Mode:            protocol.ModeCruise,
				ExecutedJournal: make(map[string]JournalRecord),
				FailureCounts:   make(map[string]int),
			}, nil
		}
		return AgentState{}, err
	}
	var st AgentState
	if err := json.Unmarshal(b, &st); err != nil {
		return AgentState{}, fmt.Errorf("parse state.db: %w", err)
	}
	if st.Mode == "" {
		st.Mode = protocol.ModeCruise
	}
	if st.ExecutedJournal == nil {
		st.ExecutedJournal = make(map[string]JournalRecord)
	}
	if st.FailureCounts == nil {
		st.FailureCounts = make(map[string]int)
	}
	return st, nil
}

// SaveState atomically persists state.db with 0600 permissions.
func SaveState(stateDir string, st AgentState) error {
	p := statePath(stateDir)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(p, b, 0600)
}

// PruneJournal removes ExecutedJournal entries older than retention.
func (st *AgentState) PruneJournal(now time.Time, retention time.Duration) {
	cutoff := now.Add(-retention)
	for id, rec := range st.ExecutedJournal {
		if rec.CompletedAt.Before(cutoff) {
			delete(st.ExecutedJournal, id)
		}
	}
}

func atomicWriteFile(dest string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%d", filepath.Base(dest), os.Getpid()))
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}
