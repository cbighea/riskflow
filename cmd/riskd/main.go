// Command riskd runs the risk-workflow API.
//
// Demo mode (-demo) creates five users with random tokens and prints them as
// shell exports. There are no built-in or hard-coded credentials.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"riskflow/internal/httpapi"
	"riskflow/internal/risk"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	demo := flag.Bool("demo", false, "create demo users and print their tokens")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if !*demo {
		// A real deployment wires an OIDC Authenticator and a Postgres Repo here.
		log.Error("only -demo mode is available; see README.md")
		os.Exit(2)
	}

	tokens := httpapi.StaticTokens{}
	users := []struct {
		env string
		p   risk.Principal
	}{
		{"ASSESSOR", risk.Principal{UserID: "ana", TenantID: "acme", Roles: []risk.Role{risk.RoleAssessor, risk.RoleRiskOwner}}},
		{"RISK_OWNER", risk.Principal{UserID: "radu", TenantID: "acme", Roles: []risk.Role{risk.RoleRiskOwner}}},
		{"COMPLIANCE", risk.Principal{UserID: "corina", TenantID: "acme", Roles: []risk.Role{risk.RoleCompliance}}},
		{"AUDITOR", risk.Principal{UserID: "aurel", TenantID: "acme", Roles: []risk.Role{risk.RoleAuditor}}},
		{"OTHER_TENANT", risk.Principal{UserID: "eve", TenantID: "globex", Roles: []risk.Role{risk.RoleAssessor, risk.RoleAuditor}}},
	}
	for _, u := range users {
		t := randomToken()
		tokens.Add(t, u.p)
		fmt.Printf("export TOKEN_%s=%s\n", u.env, t)
	}
	fmt.Printf("export RISKD=http://%s\n", *addr)

	svc := risk.NewService(risk.NewMemStore())
	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpapi.New(svc, tokens, log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Info("listening", "addr", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}

func randomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
