package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"riskflow/internal/risk"
)

// Authenticator turns a bearer token into a Principal. In production this
// verifies an OIDC/JWT access token from the identity provider and maps its
// claims (tenant, groups) to roles; the demo uses StaticTokens.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (risk.Principal, bool)
}

// StaticTokens keeps only SHA-256 hashes of tokens, so a memory dump or log
// of the map does not reveal usable credentials. Lookup is by hash, so the
// comparison does not leak timing about the token itself.
type StaticTokens map[string]risk.Principal

// Add registers token for p.
func (s StaticTokens) Add(token string, p risk.Principal) { s[hashToken(token)] = p }

func (s StaticTokens) Authenticate(_ context.Context, token string) (risk.Principal, bool) {
	p, ok := s[hashToken(token)]
	return p, ok
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

type ctxKey struct{}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="riskflow"`)
			writeError(w, http.StatusUnauthorized, "missing bearer token", nil)
			return
		}
		p, ok := s.auth.Authenticate(r.Context(), token)
		if !ok || p.TenantID == "" || p.UserID == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="riskflow", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid token", nil)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func principal(r *http.Request) risk.Principal {
	return r.Context().Value(ctxKey{}).(risk.Principal) // set by authenticate on every route
}
