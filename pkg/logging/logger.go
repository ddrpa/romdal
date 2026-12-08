package logging

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Level represents audit log severity.
type Level string

const (
	LevelInfo     Level = "INFO"
	LevelWarn     Level = "WARN"
	LevelError    Level = "ERROR"
	LevelCritical Level = "CRITICAL"
)

var sensitiveKeys = map[string]struct{}{
	"private_key_pem": {},
	"node_token":      {},
	"bootstrap_token": {},
	"token":           {},
	"authorization":   {},
	"admin_api_key":   {},
	"webhook_secret":  {},
}

// Entry is a single-line JSON structured audit log record.
type Entry struct {
	Timestamp  string         `json:"ts"`
	Level      Level          `json:"level"`
	Component  string         `json:"component"`
	RequestID  string         `json:"request_id,omitempty"`
	TaskID     string         `json:"task_id,omitempty"`
	Action     string         `json:"action,omitempty"`
	TargetKey  string         `json:"target_key,omitempty"`
	Result     string         `json:"result,omitempty"`
	DurationMS int64          `json:"duration_ms,omitempty"`
	ErrorCode  string         `json:"error_code,omitempty"`
	Msg        string         `json:"msg"`
	Extra      map[string]any `json:"extra,omitempty"`
}

// Logger writes single-line JSON audit records exclusively to its configured writer (default os.Stderr).
type Logger struct {
	mu        sync.Mutex
	component string
	out       io.Writer
}

// New creates a Logger writing to os.Stderr.
func New(component string) *Logger {
	return &Logger{
		component: component,
		out:       os.Stderr,
	}
}

// NewWithWriter creates a Logger writing to the supplied io.Writer (never os.Stdout in production).
func NewWithWriter(component string, w io.Writer) *Logger {
	if w == nil {
		w = os.Stderr
	}
	return &Logger{
		component: component,
		out:       w,
	}
}

// Log writes an audit entry, scrubbing any sensitive keys in Extra.
func (l *Logger) Log(e Entry) {
	if l == nil {
		return
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if e.Level == "" {
		e.Level = LevelInfo
	}
	if e.Component == "" {
		e.Component = l.component
	}
	if len(e.Extra) > 0 {
		e.Extra = scrubMap(e.Extra)
	}

	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(b)
}

func scrubMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		lower := strings.ToLower(k)
		if _, ok := sensitiveKeys[lower]; ok {
			out[k] = "[REDACTED]"
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			out[k] = scrubMap(nested)
			continue
		}
		out[k] = v
	}
	return out
}
