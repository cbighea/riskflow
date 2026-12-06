package risk

import (
	"sort"
	"testing"
)

// TestTransitionTable pins the full state machine: every state x every
// action. Changing the workflow means changing this table on purpose, and
// the diff shows reviewers exactly which transitions moved.
func TestTransitionTable(t *testing.T) {
	states := []State{StateDraft, StateInReview, StateApproved, StateRetired}
	actions := []Action{ActEdit, ActSubmit, ActApprove, ActReject, ActReopen, ActRetire}
	want := map[State]map[Action]State{
		StateDraft:    {ActEdit: StateDraft, ActSubmit: StateInReview, ActRetire: StateRetired},
		StateInReview: {ActApprove: StateInReview, ActReject: StateDraft},
		StateApproved: {ActReopen: StateDraft, ActRetire: StateRetired},
		StateRetired:  {},
	}
	for _, s := range states {
		for _, a := range actions {
			got, ok := Next(s, a)
			exp, expOK := want[s][a]
			if ok != expOK || got != exp {
				t.Errorf("Next(%s, %s) = (%s, %v), want (%s, %v)", s, a, got, ok, exp, expOK)
			}
		}
	}
	if len(transitions) != len(states) {
		t.Errorf("transitions has %d states, test covers %d", len(transitions), len(states))
	}
}

func TestEveryActionHasRoles(t *testing.T) {
	for _, a := range []Action{ActCreate, ActEdit, ActSubmit, ActApprove, ActReject, ActReopen, ActRetire} {
		if len(actionRoles[a]) == 0 {
			t.Errorf("action %s has no roles: nobody could perform it", a)
		}
	}
	// Auditors are read-only.
	var acts []string
	for a, roles := range actionRoles {
		for _, r := range roles {
			if r == RoleAuditor {
				acts = append(acts, string(a))
			}
		}
	}
	sort.Strings(acts)
	if len(acts) > 0 {
		t.Errorf("auditor can perform write actions: %v", acts)
	}
}
