package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"romdal/control/internal/store"
	"romdal/pkg/logging"
)

// Dispatcher asynchronously delivers outbox_events with HMAC-SHA256 signatures and exponential backoff.
type Dispatcher struct {
	store      *store.Store
	targetURL  string
	secret     string
	maxRetries int
	interval   time.Duration
	client     *http.Client
	logger     *logging.Logger
}

// NewDispatcher creates an Outbox Webhook Dispatcher.
func NewDispatcher(st *store.Store, targetURL, secret string, logger *logging.Logger) *Dispatcher {
	if logger == nil {
		logger = logging.New("romdal-control-webhook")
	}
	return &Dispatcher{
		store:      st,
		targetURL:  targetURL,
		secret:     secret,
		maxRetries: 5,
		interval:   2 * time.Second,
		client:     &http.Client{Timeout: 10 * time.Second},
		logger:     logger,
	}
}

// ComputeSignature computes the HMAC-SHA256 signature over "<timestamp>.<rawBody>".
func ComputeSignature(secret, timestamp string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature verifies an incoming X-Romdal-Signature header.
func VerifySignature(secret, timestamp, headerSig string, rawBody []byte) bool {
	expected := ComputeSignature(secret, timestamp, rawBody)
	return hmac.Equal([]byte(expected), []byte(headerSig))
}

// Run starts the background delivery loop until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	if d.targetURL == "" {
		return
	}
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()

	for {
		_ = d.FlushOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// FlushOnce delivers one batch of pending outbox events.
func (d *Dispatcher) FlushOnce(ctx context.Context) error {
	if d.targetURL == "" {
		return nil
	}
	events, err := d.store.FetchPendingOutbox(ctx, 20)
	if err != nil {
		return err
	}
	for _, ev := range events {
		if err := d.deliverOne(ctx, ev); err != nil {
			nextRetry := ev.RetryCount + 1
			backoff := time.Duration(1<<min(nextRetry, 6)) * time.Second
			_ = d.store.MarkOutboxRetry(ctx, ev.EventID, nextRetry, d.maxRetries, time.Now().UTC().Add(backoff))
			d.logger.Log(logging.Entry{
				Level:  logging.LevelWarn,
				Action: "webhook.deliver",
				Result: "RETRY",
				Msg:    fmt.Sprintf("event %s (%s) delivery failed: %v", ev.EventID, ev.EventType, err),
			})
			continue
		}
		_ = d.store.MarkOutboxDelivered(ctx, ev.EventID)
	}
	return nil
}

func (d *Dispatcher) deliverOne(ctx context.Context, ev store.OutboxEvent) error {
	body := []byte(ev.PayloadJSON)
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := ComputeSignature(d.secret, ts, body)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Romdal-Timestamp", ts)
	req.Header.Set("X-Romdal-Event-ID", ev.EventID)
	req.Header.Set("X-Romdal-Event-Type", ev.EventType)
	req.Header.Set("X-Romdal-Signature", sig)

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
