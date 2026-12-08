package webhook

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"romdal/control/internal/store"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
)

func TestWebhookOutboxSignatureDelivery(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	secret := "super-webhook-secret"
	received := make(chan bool, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Romdal-Timestamp")
		sig := r.Header.Get("X-Romdal-Signature")
		evType := r.Header.Get("X-Romdal-Event-Type")
		if evType != "node.enrolled" || !VerifySignature(secret, ts, sig, body) {
			w.WriteHeader(http.StatusBadRequest)
			received <- false
			return
		}
		w.WriteHeader(http.StatusOK)
		received <- true
	}))
	defer srv.Close()

	ctx := context.Background()
	tok, _, _ := st.CreateBootstrapToken(ctx, nil, time.Minute)
	if _, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{BootstrapToken: tok, Hostname: "n1"}); err != nil {
		t.Fatal(err)
	}

	disp := NewDispatcher(st, srv.URL, secret, logging.NewWithWriter("test-wh", io.Discard))
	if err := disp.FlushOnce(ctx); err != nil {
		t.Fatal(err)
	}

	ok := <-received
	if !ok {
		t.Fatal("webhook signature verification failed")
	}

	pending, err := st.FetchPendingOutbox(ctx, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("expected 0 pending outbox events after delivery, got %d (err=%v)", len(pending), err)
	}
}
