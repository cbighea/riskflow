// Package httpapi exposes the risk workflow as a JSON HTTP API.
//
//	POST /v1/assessments                                create (assessor)
//	GET  /v1/assessments                                list (any role in tenant)
//	GET  /v1/assessments/{id}                           read; ETag = rev
//	PUT  /v1/assessments/{id}                           title, vulnerable-groups note (If-Match)
//	POST /v1/assessments/{id}/risks                     add a risk (If-Match)
//	PUT  /v1/assessments/{id}/risks/{riskID}            replace a risk (If-Match)
//	POST /v1/assessments/{id}/submit                    draft -> in_review (If-Match)
//	POST /v1/assessments/{id}/signoffs                  approve / reject (If-Match)
//	POST /v1/assessments/{id}/reopen                    approved -> draft, new version (If-Match)
//	POST /v1/assessments/{id}/retire                    -> retired (If-Match)
//	GET  /v1/assessments/{id}/audit                     audit events for one assessment
//	GET  /v1/audit/verify                               re-check the tenant's hash chain
//
// Every write needs If-Match with the current rev, so two reviewers cannot
// overwrite each other and a signer always signs the version they read.
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"riskflow/internal/risk"
)

const maxBody = 64 << 10 // 64 KiB per request

type Server struct {
	svc  *risk.Service
	auth Authenticator
	log  *slog.Logger
	mux  *http.ServeMux
}

func New(svc *risk.Service, auth Authenticator, log *slog.Logger) http.Handler {
	s := &Server{svc: svc, auth: auth, log: log, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /v1/assessments", s.create)
	s.mux.HandleFunc("GET /v1/assessments", s.list)
	s.mux.HandleFunc("GET /v1/assessments/{id}", s.get)
	s.mux.HandleFunc("PUT /v1/assessments/{id}", s.update)
	s.mux.HandleFunc("POST /v1/assessments/{id}/risks", s.addRisk)
	s.mux.HandleFunc("PUT /v1/assessments/{id}/risks/{riskID}", s.replaceRisk)
	s.mux.HandleFunc("POST /v1/assessments/{id}/submit", s.submit)
	s.mux.HandleFunc("POST /v1/assessments/{id}/signoffs", s.signOff)
	s.mux.HandleFunc("POST /v1/assessments/{id}/reopen", s.reopen)
	s.mux.HandleFunc("POST /v1/assessments/{id}/retire", s.retire)
	s.mux.HandleFunc("GET /v1/assessments/{id}/audit", s.audit)
	s.mux.HandleFunc("GET /v1/audit/verify", s.verify)
	return secureHeaders(s.authenticate(s.mux))
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// ---- handlers ----

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var in risk.CreateInput
	if !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.Create(r.Context(), principal(r), in)
	s.respondAssessment(w, r, http.StatusCreated, a, err)
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	as, err := s.svc.List(r.Context(), principal(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": as})
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	a, err := s.svc.Get(r.Context(), principal(r), r.PathValue("id"))
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	var in risk.UpdateInput
	rev, ok := s.ifMatch(w, r)
	if !ok || !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.Update(r.Context(), principal(r), r.PathValue("id"), rev, in)
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

func (s *Server) addRisk(w http.ResponseWriter, r *http.Request) {
	var in risk.RiskInput
	rev, ok := s.ifMatch(w, r)
	if !ok || !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.AddRisk(r.Context(), principal(r), r.PathValue("id"), rev, in)
	s.respondAssessment(w, r, http.StatusCreated, a, err)
}

func (s *Server) replaceRisk(w http.ResponseWriter, r *http.Request) {
	var in risk.RiskInput
	rev, ok := s.ifMatch(w, r)
	if !ok || !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.ReplaceRisk(r.Context(), principal(r), r.PathValue("id"), rev, r.PathValue("riskID"), in)
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	rev, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	a, err := s.svc.Submit(r.Context(), principal(r), r.PathValue("id"), rev)
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

func (s *Server) signOff(w http.ResponseWriter, r *http.Request) {
	var in risk.SignOffInput
	rev, ok := s.ifMatch(w, r)
	if !ok || !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.SignOff(r.Context(), principal(r), r.PathValue("id"), rev, in)
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

type reasonInput struct {
	Reason string `json:"reason"`
}

func (s *Server) reopen(w http.ResponseWriter, r *http.Request) {
	var in reasonInput
	rev, ok := s.ifMatch(w, r)
	if !ok || !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.Reopen(r.Context(), principal(r), r.PathValue("id"), rev, in.Reason)
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

func (s *Server) retire(w http.ResponseWriter, r *http.Request) {
	var in reasonInput
	rev, ok := s.ifMatch(w, r)
	if !ok || !s.decode(w, r, &in) {
		return
	}
	a, err := s.svc.Retire(r.Context(), principal(r), r.PathValue("id"), rev, in.Reason)
	s.respondAssessment(w, r, http.StatusOK, a, err)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	evs, err := s.svc.AuditTrail(r.Context(), principal(r), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": evs})
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	n, err := s.svc.VerifyAudit(r.Context(), principal(r))
	if errors.Is(err, risk.ErrForbidden) {
		s.fail(w, r, err)
		return
	}
	res := map[string]any{"events": n, "valid": err == nil}
	if err != nil {
		res["error"] = err.Error()
		s.log.Error("audit chain verification failed", "tenant", principal(r).TenantID, "err", err)
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- plumbing ----

// decode reads one JSON object, rejecting unknown fields, trailing data and
// bodies over maxBody. It writes the error response itself.
func (s *Server) decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("body must be a single JSON object")
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large", nil)
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error(), nil)
		}
		return false
	}
	return true
}

// ifMatch reads the expected rev from If-Match ("3" or W/"3" or 3).
func (s *Server) ifMatch(w http.ResponseWriter, r *http.Request) (int, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("If-Match")), "W/")
	if v == "" {
		writeError(w, http.StatusPreconditionRequired, "If-Match header with the current rev is required", nil)
		return 0, false
	}
	rev, err := strconv.Atoi(strings.Trim(v, `"`))
	if err != nil || rev < 1 {
		writeError(w, http.StatusBadRequest, "If-Match must be the assessment rev", nil)
		return 0, false
	}
	return rev, true
}

func (s *Server) respondAssessment(w http.ResponseWriter, r *http.Request, status int, a *risk.Assessment, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, a.Rev))
	writeJSON(w, status, a)
}

// fail maps domain errors to HTTP. Unknown errors are logged and hidden.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ve *risk.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusUnprocessableEntity, "validation failed", ve.Problems)
	case errors.Is(err, risk.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found", nil) // also for other tenants' ids
	case errors.Is(err, risk.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error(), nil)
	case errors.Is(err, risk.ErrStale):
		writeError(w, http.StatusPreconditionFailed, err.Error(), nil)
	case errors.Is(err, risk.ErrInvalidState), errors.Is(err, risk.ErrConflict):
		writeError(w, http.StatusConflict, err.Error(), nil)
	default:
		s.log.Error("internal error", "method", r.Method, "path", r.URL.Path, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error", nil)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string, problems []string) {
	body := map[string]any{"error": msg}
	if problems != nil {
		body["problems"] = problems
	}
	writeJSON(w, status, body)
}
