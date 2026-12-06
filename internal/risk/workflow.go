package risk

// Action is something a principal does to an assessment. Every successful
// action produces exactly one audit event.
type Action string

const (
	ActCreate  Action = "create"
	ActEdit    Action = "edit"    // change title/notes, add or replace a risk
	ActSubmit  Action = "submit"  // draft -> in_review
	ActApprove Action = "approve" // sign-off; in_review -> approved once all required roles signed
	ActReject  Action = "reject"  // in_review -> draft, sign-offs cleared
	ActReopen  Action = "reopen"  // approved -> draft, new version (Art. 9(2): iterative)
	ActRetire  Action = "retire"  // draft|approved -> retired
)

// transitions is the whole state machine: state -> action -> next state.
// ActApprove lists in_review as its target; the service moves to approved
// only when the last required sign-off arrives (see Service.SignOff).
var transitions = map[State]map[Action]State{
	StateDraft: {
		ActEdit:   StateDraft,
		ActSubmit: StateInReview,
		ActRetire: StateRetired,
	},
	StateInReview: {
		ActApprove: StateInReview,
		ActReject:  StateDraft,
	},
	StateApproved: {
		ActReopen: StateDraft,
		ActRetire: StateRetired,
	},
	StateRetired: {},
}

// actionRoles says which roles may perform each action. Holding the role is
// necessary but not sufficient: sign-off also applies segregation of duties.
var actionRoles = map[Action][]Role{
	ActCreate:  {RoleAssessor},
	ActEdit:    {RoleAssessor},
	ActSubmit:  {RoleAssessor},
	ActApprove: {RoleRiskOwner, RoleCompliance},
	ActReject:  {RoleRiskOwner, RoleCompliance},
	ActReopen:  {RoleAssessor, RoleRiskOwner},
	ActRetire:  {RoleAdmin},
}

// Next returns the state after action a in state s, or false if a is not
// allowed in s.
func Next(s State, a Action) (State, bool) {
	next, ok := transitions[s][a]
	return next, ok
}

// mayPerform reports whether p holds any role allowed to perform a.
func mayPerform(p Principal, a Action) bool {
	for _, r := range actionRoles[a] {
		if p.Has(r) {
			return true
		}
	}
	return false
}
