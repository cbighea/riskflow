package risk

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

var (
	ctx        = context.Background()
	assessor   = Principal{UserID: "ana", TenantID: "acme", Roles: []Role{RoleAssessor}}
	owner      = Principal{UserID: "radu", TenantID: "acme", Roles: []Role{RoleRiskOwner}}
	compliance = Principal{UserID: "corina", TenantID: "acme", Roles: []Role{RoleCompliance}}
	auditor    = Principal{UserID: "aurel", TenantID: "acme", Roles: []Role{RoleAuditor}}
	admin      = Principal{UserID: "adi", TenantID: "acme", Roles: []Role{RoleAdmin}}
	// One person holding every role: segregation of duties must still stop them.
	superuser = Principal{UserID: "sam", TenantID: "acme", Roles: []Role{RoleAssessor, RoleRiskOwner, RoleCompliance}}
	outsider  = Principal{UserID: "eve", TenantID: "globex", Roles: []Role{RoleAssessor, RoleRiskOwner, RoleCompliance, RoleAuditor, RoleAdmin}}
)

func newTestService() (*Service, *MemStore) {
	st := NewMemStore()
	s := NewService(st)
	t0 := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	n := 0
	s.now = func() time.Time { n++; return t0.Add(time.Duration(n) * time.Second) }
	id := 0
	s.newID = func() string { id++; return fmt.Sprintf("id%03d", id) }
	return s, st
}

func goodRisk() RiskInput {
	return RiskInput{
		Hazard: "Ranks applicants lower by age proxies", Source: SourceIntendedUse,
		AffectedGroups: []string{"applicants"}, Inherent: Score{4, 4},
		Mitigations: []MitigationInput{{Type: MitigationDesign, Description: "Drop age proxies", Owner: "ml"}},
		Residual:    &Score{2, 3},
	}
}

// readyForReview builds an assessment that passes completeness, in review.
func readyForReview(t *testing.T, s *Service) *Assessment {
	t.Helper()
	a := must(t)(s.Create(ctx, assessor, CreateInput{SystemID: "cv", Title: "CV screener"}))
	a = must(t)(s.AddRisk(ctx, assessor, a.ID, a.Rev, goodRisk()))
	a = must(t)(s.Update(ctx, assessor, a.ID, a.Rev, UpdateInput{Title: "CV screener", VulnerableGroupsNote: "No minors"}))
	return must(t)(s.Submit(ctx, assessor, a.ID, a.Rev))
}

func must(t *testing.T) func(*Assessment, error) *Assessment {
	return func(a *Assessment, err error) *Assessment {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return a
	}
}

func wantErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
}

func TestHappyPathToApproved(t *testing.T) {
	s, st := newTestService()
	a := readyForReview(t, s)
	if a.State != StateInReview {
		t.Fatalf("state = %s", a.State)
	}
	a = must(t)(s.SignOff(ctx, owner, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove}))
	if a.State != StateInReview {
		t.Fatalf("one sign-off must not approve; state = %s", a.State)
	}
	a = must(t)(s.SignOff(ctx, compliance, a.ID, a.Rev, SignOffInput{Role: RoleCompliance, Decision: DecisionApprove}))
	if a.State != StateApproved {
		t.Fatalf("state = %s, want approved", a.State)
	}
	for _, so := range a.SignOffs {
		if so.ContentHash != a.ContentHash() {
			t.Errorf("sign-off by %s is not bound to the approved content", so.UserID)
		}
	}
	evs, _ := st.Audit(ctx, "acme", a.ID)
	if len(evs) != a.Rev {
		t.Fatalf("%d audit events for rev %d: every change needs exactly one event", len(evs), a.Rev)
	}
	if err := VerifyChain(evs); err != nil {
		t.Fatal(err)
	}
}

func TestSegregationOfDuties(t *testing.T) {
	s, _ := newTestService()

	// The author cannot sign even when holding the sign-off roles.
	a := must(t)(s.Create(ctx, superuser, CreateInput{SystemID: "cv", Title: "t"}))
	a = must(t)(s.AddRisk(ctx, superuser, a.ID, a.Rev, goodRisk()))
	a = must(t)(s.Update(ctx, superuser, a.ID, a.Rev, UpdateInput{Title: "t", VulnerableGroupsNote: "n"}))
	a = must(t)(s.Submit(ctx, superuser, a.ID, a.Rev))
	_, err := s.SignOff(ctx, superuser, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove})
	wantErr(t, err, ErrForbidden)

	// One person cannot fill both required roles.
	b := readyForReview(t, s)
	both := Principal{UserID: "bo", TenantID: "acme", Roles: []Role{RoleRiskOwner, RoleCompliance}}
	b = must(t)(s.SignOff(ctx, both, b.ID, b.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove}))
	_, err = s.SignOff(ctx, both, b.ID, b.Rev, SignOffInput{Role: RoleCompliance, Decision: DecisionApprove})
	wantErr(t, err, ErrForbidden)

	// A role signs once per version.
	owner2 := Principal{UserID: "rita", TenantID: "acme", Roles: []Role{RoleRiskOwner}}
	_, err = s.SignOff(ctx, owner2, b.ID, b.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove})
	wantErr(t, err, ErrConflict)

	// You cannot sign as a role you do not hold.
	_, err = s.SignOff(ctx, compliance, b.ID, b.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove})
	wantErr(t, err, ErrForbidden)
}

func TestRejectReturnsToDraftAndClearsSignOffs(t *testing.T) {
	s, _ := newTestService()
	a := readyForReview(t, s)
	a = must(t)(s.SignOff(ctx, owner, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove}))

	_, err := s.SignOff(ctx, compliance, a.ID, a.Rev, SignOffInput{Role: RoleCompliance, Decision: DecisionReject})
	wantErr(t, err, ErrValidation) // a rejection needs a reason

	a = must(t)(s.SignOff(ctx, compliance, a.ID, a.Rev, SignOffInput{Role: RoleCompliance, Decision: DecisionReject, Comment: "Missing misuse risks"}))
	if a.State != StateDraft || len(a.SignOffs) != 0 {
		t.Fatalf("after reject: state=%s signoffs=%d", a.State, len(a.SignOffs))
	}
}

func TestFrozenWhileInReviewAndAfterApproval(t *testing.T) {
	s, _ := newTestService()
	a := readyForReview(t, s)
	_, err := s.AddRisk(ctx, assessor, a.ID, a.Rev, goodRisk())
	wantErr(t, err, ErrInvalidState)

	a = must(t)(s.SignOff(ctx, owner, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove}))
	a = must(t)(s.SignOff(ctx, compliance, a.ID, a.Rev, SignOffInput{Role: RoleCompliance, Decision: DecisionApprove}))
	_, err = s.Update(ctx, assessor, a.ID, a.Rev, UpdateInput{Title: "changed after approval"})
	wantErr(t, err, ErrInvalidState)
}

func TestReopenStartsNewVersion(t *testing.T) {
	s, _ := newTestService()
	a := readyForReview(t, s)
	a = must(t)(s.SignOff(ctx, owner, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove}))
	a = must(t)(s.SignOff(ctx, compliance, a.ID, a.Rev, SignOffInput{Role: RoleCompliance, Decision: DecisionApprove}))

	_, err := s.Reopen(ctx, owner, a.ID, a.Rev, "")
	wantErr(t, err, ErrValidation)
	a = must(t)(s.Reopen(ctx, owner, a.ID, a.Rev, "Drift found in monitoring"))
	if a.State != StateDraft || a.Version != 2 || len(a.SignOffs) != 0 {
		t.Fatalf("after reopen: state=%s version=%d signoffs=%d", a.State, a.Version, len(a.SignOffs))
	}
}

func TestSubmitCompleteness(t *testing.T) {
	s, _ := newTestService()
	a := must(t)(s.Create(ctx, assessor, CreateInput{SystemID: "cv", Title: "t"}))
	_, err := s.Submit(ctx, assessor, a.ID, a.Rev)
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 2 {
		t.Fatalf("want 2 problems (no risks, no vulnerable-groups note), got %v", err)
	}

	high := goodRisk()
	high.Mitigations = nil
	high.Residual = &Score{3, 3} // 9 > threshold 8, no rationale
	a = must(t)(s.AddRisk(ctx, assessor, a.ID, a.Rev, high))
	a = must(t)(s.Update(ctx, assessor, a.ID, a.Rev, UpdateInput{Title: "t", VulnerableGroupsNote: "n"}))
	_, err = s.Submit(ctx, assessor, a.ID, a.Rev)
	if !errors.As(err, &ve) || len(ve.Problems) != 2 {
		t.Fatalf("want 2 problems (no mitigation, no rationale), got %v", err)
	}
}

func TestRiskInputValidation(t *testing.T) {
	s, _ := newTestService()
	a := must(t)(s.Create(ctx, assessor, CreateInput{SystemID: "cv", Title: "t"}))
	cases := map[string]func(r *RiskInput){
		"score out of range":   func(r *RiskInput) { r.Inherent = Score{0, 6} },
		"residual > inherent":  func(r *RiskInput) { r.Residual = &Score{5, 5} },
		"unknown source":       func(r *RiskInput) { r.Source = "vibes" },
		"unknown mitigation":   func(r *RiskInput) { r.Mitigations[0].Type = "hope" },
		"empty hazard":         func(r *RiskInput) { r.Hazard = "   " },
		"oversized hazard":     func(r *RiskInput) { r.Hazard = string(make([]byte, maxLongText+1)) },
		"invalid utf-8":        func(r *RiskInput) { r.Hazard = "\xff" },
		"too many groups":      func(r *RiskInput) { r.AffectedGroups = make([]string, maxGroups+1) },
		"mitigation w/o owner": func(r *RiskInput) { r.Mitigations[0].Owner = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := goodRisk()
			mutate(&in)
			_, err := s.AddRisk(ctx, assessor, a.ID, a.Rev, in)
			wantErr(t, err, ErrValidation)
		})
	}
}

func TestStaleRevisionRejected(t *testing.T) {
	s, _ := newTestService()
	a := must(t)(s.Create(ctx, assessor, CreateInput{SystemID: "cv", Title: "t"}))
	must(t)(s.AddRisk(ctx, assessor, a.ID, a.Rev, goodRisk()))
	_, err := s.AddRisk(ctx, assessor, a.ID, a.Rev, goodRisk()) // same, now old, rev
	wantErr(t, err, ErrStale)
}

func TestTenantIsolation(t *testing.T) {
	s, _ := newTestService()
	a := readyForReview(t, s)

	_, err := s.Get(ctx, outsider, a.ID)
	wantErr(t, err, ErrNotFound)
	_, err = s.SignOff(ctx, outsider, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove})
	wantErr(t, err, ErrNotFound)
	_, err = s.AuditTrail(ctx, outsider, a.ID)
	wantErr(t, err, ErrNotFound)
	list, _ := s.List(ctx, outsider)
	if len(list) != 0 {
		t.Fatalf("outsider sees %d assessments", len(list))
	}
	evs, _ := s.AuditTrail(ctx, Principal{UserID: "x", TenantID: "globex", Roles: []Role{RoleAuditor}}, "")
	if len(evs) != 0 {
		t.Fatalf("outsider sees %d audit events", len(evs))
	}
}

func TestRolePermissions(t *testing.T) {
	s, _ := newTestService()
	_, err := s.Create(ctx, auditor, CreateInput{SystemID: "cv", Title: "t"})
	wantErr(t, err, ErrForbidden)
	a := readyForReview(t, s)
	_, err = s.AuditTrail(ctx, owner, a.ID)
	wantErr(t, err, ErrForbidden)
	_, err = s.Retire(ctx, owner, a.ID, a.Rev, "x")
	wantErr(t, err, ErrForbidden)
	_, err = s.Retire(ctx, admin, a.ID, a.Rev, "x") // admin may retire, but not mid-review
	wantErr(t, err, ErrInvalidState)
}

func TestFailedMutationWritesNothing(t *testing.T) {
	s, st := newTestService()
	a := readyForReview(t, s)
	before, _ := st.Audit(ctx, "acme", "")
	_, err := s.SignOff(ctx, assessor, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove})
	wantErr(t, err, ErrForbidden)
	after, _ := st.Audit(ctx, "acme", "")
	got, _ := s.Get(ctx, assessor, a.ID)
	if len(after) != len(before) || got.Rev != a.Rev || got.State != a.State {
		t.Fatal("a refused action changed state or wrote an audit event")
	}
}

func TestReturnedValuesDoNotAliasStore(t *testing.T) {
	s, _ := newTestService()
	a := readyForReview(t, s)
	a.Risks[0].Hazard = "tampered via returned pointer"
	a.State = StateApproved
	got, _ := s.Get(ctx, assessor, a.ID)
	if got.State != StateInReview || got.Risks[0].Hazard == "tampered via returned pointer" {
		t.Fatal("caller mutated stored assessment through a returned value")
	}
}

// Two reviewers (or a double-click) racing on the same rev: exactly one wins,
// the rest get ErrStale, and the chain still has one event per success.
func TestConcurrentWritesOneWinner(t *testing.T) {
	s, st := newTestService()
	s.newID = randomID // the test counter is not goroutine-safe
	s.now = time.Now
	a := must(t)(s.Create(ctx, assessor, CreateInput{SystemID: "cv", Title: "t"}))
	const n = 32
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := s.AddRisk(ctx, assessor, a.ID, a.Rev, goodRisk())
			errs <- err
		}()
	}
	wins := 0
	for range n {
		if err := <-errs; err == nil {
			wins++
		} else if !errors.Is(err, ErrStale) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	evs, _ := st.Audit(ctx, "acme", "")
	if wins != 1 || len(evs) != 2 {
		t.Fatalf("wins=%d events=%d, want 1 and 2", wins, len(evs))
	}
}
