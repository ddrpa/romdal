package auth

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"romdal/control/internal/store"
)

type ctxKey string

const nodeCtxKey ctxKey = "romdal_node"

// NodeFromContext retrieves the authenticated NodeRecord from request context.
func NodeFromContext(ctx context.Context) (*store.NodeRecord, bool) {
	n, ok := ctx.Value(nodeCtxKey).(*store.NodeRecord)
	return n, ok
}

// AdminMiddleware enforces constant-time Bearer token validation for northbound /api/v1/* endpoints.
func AdminMiddleware(adminAPIKey string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := extractBearer(r.Header.Get("Authorization"))
		if tok == "" || adminAPIKey == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(adminAPIKey)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NodeMiddleware authenticates southbound requests via X-Node-ID + Bearer node_token.
func NodeMiddleware(st *store.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nodeID := strings.TrimSpace(r.Header.Get("X-Node-ID"))
		tok := extractBearer(r.Header.Get("Authorization"))
		if nodeID == "" || tok == "" {
			http.Error(w, `{"error":"missing node credentials"}`, http.StatusUnauthorized)
			return
		}
		node, err := st.AuthenticateNode(r.Context(), nodeID, tok)
		if err != nil {
			http.Error(w, `{"error":"invalid or revoked node credentials"}`, http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), nodeCtxKey, node)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractBearer(hdr string) string {
	parts := strings.SplitN(strings.TrimSpace(hdr), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
