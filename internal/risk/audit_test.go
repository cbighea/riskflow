package risk

import (
	"math/rand"
	"slices"
	"testing"
)

func chainOf(t *testing.T) []AuditEvent {
	t.Helper()
	s, st := newTestService()
	a := readyForReview(t, s)
	must(t)(s.SignOff(ctx, owner, a.ID, a.Rev, SignOffInput{Role: RoleRiskOwner, Decision: DecisionApprove, Comment: "ok"}))
	evs, _ := st.Audit(ctx, "acme", "")
	if err := VerifyChain(evs); err != nil {
		t.Fatalf("fresh chain does not verify: %v", err)
	}
	return evs
}

func TestAuditTamperDetection(t *testing.T) {
	tamper := map[string]func([]AuditEvent) []AuditEvent{
		"edit actor": func(e []AuditEvent) []AuditEvent { e[1].Actor = "mallory"; return e },
		"edit detail": func(e []AuditEvent) []AuditEvent {
			e[len(e)-1].Detail = map[string]string{"role": "risk_owner", "comment": "forged"}
			return e
		},
		"backdate":       func(e []AuditEvent) []AuditEvent { e[2].At = e[2].At.Add(-24 * 3600e9); return e },
		"delete middle":  func(e []AuditEvent) []AuditEvent { return slices.Delete(e, 2, 3) },
		"swap two":       func(e []AuditEvent) []AuditEvent { e[1], e[2] = e[2], e[1]; return e },
		"rehash one row": func(e []AuditEvent) []AuditEvent { e[1].Actor = "mallory"; e[1].Hash = e[1].computeHash(); return e },
	}
	for name, f := range tamper {
		t.Run(name, func(t *testing.T) {
			if err := VerifyChain(f(chainOf(t))); err == nil {
				t.Fatal("tampering was not detected")
			}
		})
	}
}

// TestInvariantsUnderRandomWorkflows drives many random sequences of actions
// by random principals and checks after every step that the rules hold,
// whatever the order. Failures print the seed to replay.
func TestInvariantsUnderRandomWorkflows(t *testing.T) {
	people := []Principal{assessor, owner, compliance, auditor, admin, superuser, outsider,
		{UserID: "rita", TenantID: "acme", Roles: []Role{RoleRiskOwner}},
		{UserID: "cleo", TenantID: "acme", Roles: []Role{RoleCompliance}}}
	reached := map[State]int{}
	for seed := int64(1); seed <= 500; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s, st := newTestService()
		a := must(t)(s.Create(ctx, assessor, CreateInput{SystemID: "cv", Title: "t"}))
		successes := 1
		for step := 0; step < 80; step++ {
			p := people[rng.Intn(len(people))]
			cur, _ := s.Get(ctx, assessor, a.ID)
			rev := cur.Rev
			if rng.Intn(10) == 0 {
				rev-- // sometimes stale
			}
			var err error
			switch rng.Intn(7) {
			case 0:
				_, err = s.AddRisk(ctx, p, a.ID, rev, goodRisk())
			case 1:
				_, err = s.Update(ctx, p, a.ID, rev, UpdateInput{Title: "t", VulnerableGroupsNote: "n"})
			case 2:
				_, err = s.Submit(ctx, p, a.ID, rev)
			case 3, 4:
				role := RequiredSignOffs[rng.Intn(len(RequiredSignOffs))]
				d := DecisionApprove
				if rng.Intn(4) == 0 {
					d = DecisionReject
				}
				_, err = s.SignOff(ctx, p, a.ID, rev, SignOffInput{Role: role, Decision: d, Comment: "c"})
			case 5:
				_, err = s.Reopen(ctx, p, a.ID, rev, "monitoring")
			case 6:
				if rng.Intn(8) != 0 { // retire is terminal; keep it rare so walks go deep
					continue
				}
				_, err = s.Retire(ctx, p, a.ID, rev, "withdrawn")
			}
			if err == nil {
				successes++
			}
			got, _ := s.Get(ctx, assessor, a.ID)
			evs, _ := st.Audit(ctx, "acme", a.ID)
			checkInvariants(t, seed, step, got, evs, successes)
			reached[got.State]++
		}
	}
	// Guard against a vacuous walk that never gets past draft.
	for _, st := range []State{StateDraft, StateInReview, StateApproved, StateRetired} {
		if reached[st] == 0 {
			t.Errorf("random walk never reached %s; invariants were not exercised there", st)
		}
	}
	t.Logf("states visited: %v", reached)
}

func checkInvariants(t *testing.T, seed int64, step int, a *Assessment, evs []AuditEvent, successes int) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("seed %d step %d: "+format, append([]any{seed, step}, args...)...)
	}
	if len(evs) != successes || a.Rev != successes {
		fail("%d successful actions, %d audit events, rev %d", successes, len(evs), a.Rev)
	}
	if err := VerifyChain(evs); err != nil {
		fail("%v", err)
	}
	last := evs[len(evs)-1]
	if last.ToState != a.State || last.ContentHash != a.ContentHash() || last.Rev != a.Rev {
		fail("last audit event does not describe current state")
	}
	if a.State == StateApproved && !allSigned(a.SignOffs) {
		fail("approved without all required sign-offs")
	}
	signers := map[string]bool{}
	for _, so := range a.SignOffs {
		if signers[so.UserID] {
			fail("%s signed twice", so.UserID)
		}
		signers[so.UserID] = true
		if slices.Contains(a.Contributors, so.UserID) {
			fail("contributor %s signed their own version", so.UserID)
		}
		if so.ContentHash != a.ContentHash() {
			fail("sign-off not bound to current content")
		}
	}
	if (a.State == StateDraft) && len(a.SignOffs) != 0 {
		fail("draft carries sign-offs")
	}
	for _, e := range evs {
		if e.TenantID != "acme" {
			fail("foreign tenant event in chain")
		}
	}
}
