package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"riskflow/internal/risk"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	tokens := StaticTokens{}
	tokens.Add("tok-assessor", risk.Principal{UserID: "ana", TenantID: "acme", Roles: []risk.Role{risk.RoleAssessor}})
	tokens.Add("tok-auditor", risk.Principal{UserID: "aurel", TenantID: "acme", Roles: []risk.Role{risk.RoleAuditor}})
	tokens.Add("tok-other", risk.Principal{UserID: "eve", TenantID: "globex", Roles: []risk.Role{risk.RoleAssessor, risk.RoleAuditor}})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewServer(New(risk.NewService(risk.NewMemStore()), tokens, log))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, srv *httptest.Server, token, method, path, ifMatch, body string) (int, map[string]any, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out, res.Header
}

func create(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	code, body, h := do(t, srv, "tok-assessor", "POST", "/v1/assessments", "", `{"system_id":"cv","title":"CV"}`)
	if code != http.StatusCreated || h.Get("ETag") != `"1"` {
		t.Fatalf("create: %d %v etag=%s", code, body, h.Get("ETag"))
	}
	return body["id"].(string)
}

func TestHTTPGuards(t *testing.T) {
	srv := newTestServer(t)
	id := create(t, srv)
	risks := "/v1/assessments/" + id + "/risks"
	validRisk := `{"hazard":"h","source":"intended_use","inherent":{"likelihood":2,"severity":2}}`

	cases := []struct {
		name, token, method, path, ifMatch, body string
		want                                     int
	}{
		{"no token", "", "GET", "/v1/assessments", "", "", 401},
		{"bad token", "nope", "GET", "/v1/assessments", "", "", 401},
		{"other tenant read", "tok-other", "GET", "/v1/assessments/" + id, "", "", 404},
		{"other tenant write", "tok-other", "POST", risks, `"1"`, validRisk, 404},
		{"other tenant audit", "tok-other", "GET", "/v1/assessments/" + id + "/audit", "", "", 404},
		{"auditor cannot write", "tok-auditor", "POST", "/v1/assessments", "", `{"system_id":"x","title":"y"}`, 403},
		{"write without If-Match", "tok-assessor", "POST", risks, "", validRisk, 428},
		{"garbage If-Match", "tok-assessor", "POST", risks, `"abc"`, validRisk, 400},
		{"stale If-Match", "tok-assessor", "POST", risks, `"7"`, validRisk, 412},
		{"unknown field", "tok-assessor", "POST", risks, `"1"`, `{"hazard":"h","is_admin":true}`, 400},
		{"two JSON objects", "tok-assessor", "POST", risks, `"1"`, validRisk + validRisk, 400},
		{"oversized body", "tok-assessor", "POST", risks, `"1"`, `{"hazard":"` + strings.Repeat("a", maxBody) + `"}`, 413},
		{"invalid scores", "tok-assessor", "POST", risks, `"1"`, `{"hazard":"h","source":"intended_use","inherent":{"likelihood":9,"severity":2}}`, 422},
		{"tenant_id in body is rejected", "tok-assessor", "POST", "/v1/assessments", "", `{"system_id":"x","title":"y","tenant_id":"globex"}`, 400},
		{"submit incomplete", "tok-assessor", "POST", "/v1/assessments/" + id + "/submit", `"1"`, "", 422},
		{"unknown route", "tok-assessor", "DELETE", "/v1/assessments/" + id, "", "", 405},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body, h := do(t, srv, c.token, c.method, c.path, c.ifMatch, c.body)
			if code != c.want {
				t.Fatalf("got %d %v, want %d", code, body, c.want)
			}
			if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
				t.Error("security headers missing")
			}
		})
	}
}

func TestHTTPAuditVerify(t *testing.T) {
	srv := newTestServer(t)
	id := create(t, srv)
	code, _, _ := do(t, srv, "tok-assessor", "POST", "/v1/assessments/"+id+"/risks", `"1"`,
		`{"hazard":"h","source":"intended_use","inherent":{"likelihood":2,"severity":2},"residual":{"likelihood":1,"severity":2}}`)
	if code != 201 {
		t.Fatalf("add risk: %d", code)
	}
	code, body, _ := do(t, srv, "tok-auditor", "GET", "/v1/audit/verify", "", "")
	if code != 200 || body["valid"] != true || body["events"] != float64(2) {
		t.Fatalf("verify: %d %v", code, body)
	}
	code, body, _ = do(t, srv, "tok-other", "GET", "/v1/audit/verify", "", "")
	if code != 200 || body["events"] != float64(0) {
		t.Fatalf("other tenant sees events: %d %v", code, body)
	}
	code, _, _ = do(t, srv, "tok-assessor", "GET", "/v1/audit/verify", "", "")
	if code != 403 {
		t.Fatalf("assessor may not read the audit log, got %d", code)
	}
}
