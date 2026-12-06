package risk

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrForbidden    = errors.New("forbidden")
	ErrStale        = errors.New("stale revision: reload and retry")
	ErrConflict     = errors.New("conflict")
	ErrInvalidState = errors.New("action not allowed in the current state")
	ErrValidation   = errors.New("validation failed")
)

// ValidationError lists every problem at once, so the UI can show them all.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "validation failed: " + strings.Join(e.Problems, "; ")
}
func (e *ValidationError) Is(target error) bool { return target == ErrValidation }

// Limits on untrusted input.
const (
	maxShortText  = 200
	maxLongText   = 4000
	maxRisks      = 200
	maxMitigation = 50
	maxGroups     = 20
	maxRefs       = 20
)

// Service holds the workflow rules. It trusts nothing from the caller except
// the Principal, which the transport layer builds from a verified credential.
type Service struct {
	repo  Repo
	now   func() time.Time
	newID func() string
	// AcceptThreshold: a residual score above it needs a written acceptance
	// rationale, and an inherent score above it needs at least one mitigation.
	AcceptThreshold int
}

// NewService returns a Service with a 1..25 acceptance threshold of 8.
func NewService(repo Repo) *Service {
	return &Service{repo: repo, now: time.Now, newID: randomID, AcceptThreshold: 8}
}

func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ---- inputs ----

type CreateInput struct {
	SystemID      string   `json:"system_id"`
	Title         string   `json:"title"`
	FrameworkRefs []string `json:"framework_refs"`
}

type UpdateInput struct {
	Title                string `json:"title"`
	VulnerableGroupsNote string `json:"vulnerable_groups_note"`
}

type MitigationInput struct {
	Type        MitigationType `json:"type"`
	Description string         `json:"description"`
	Owner       string         `json:"owner"`
}

type RiskInput struct {
	Hazard              string            `json:"hazard"`
	Source              Source            `json:"source"`
	AffectedGroups      []string          `json:"affected_groups"`
	Inherent            Score             `json:"inherent"`
	Mitigations         []MitigationInput `json:"mitigations"`
	Residual            *Score            `json:"residual"`
	AcceptanceRationale string            `json:"acceptance_rationale"`
}

type SignOffInput struct {
	Role     Role     `json:"role"`
	Decision Decision `json:"decision"`
	Comment  string   `json:"comment"`
}

// ---- reads ----

func (s *Service) Get(ctx context.Context, p Principal, id string) (*Assessment, error) {
	return s.repo.Get(ctx, p.TenantID, id)
}

func (s *Service) List(ctx context.Context, p Principal) ([]*Assessment, error) {
	return s.repo.List(ctx, p.TenantID)
}

// AuditTrail returns the events for one assessment (or all, if id is empty).
func (s *Service) AuditTrail(ctx context.Context, p Principal, id string) ([]AuditEvent, error) {
	if !p.Has(RoleAuditor) && !p.Has(RoleCompliance) && !p.Has(RoleAdmin) {
		return nil, ErrForbidden
	}
	if id != "" {
		if _, err := s.repo.Get(ctx, p.TenantID, id); err != nil {
			return nil, err
		}
	}
	return s.repo.Audit(ctx, p.TenantID, id)
}

// VerifyAudit re-computes the caller's tenant chain end to end.
func (s *Service) VerifyAudit(ctx context.Context, p Principal) (int, error) {
	events, err := s.AuditTrail(ctx, p, "")
	if err != nil {
		return 0, err
	}
	return len(events), VerifyChain(events)
}

// ---- writes ----

func (s *Service) Create(ctx context.Context, p Principal, in CreateInput) (*Assessment, error) {
	if !mayPerform(p, ActCreate) {
		return nil, ErrForbidden
	}
	v := &validator{}
	v.text("system_id", in.SystemID, maxShortText, true)
	v.text("title", in.Title, maxShortText, true)
	v.list("framework_refs", in.FrameworkRefs, maxRefs)
	if err := v.err(); err != nil {
		return nil, err
	}
	refs := cloneSlice(in.FrameworkRefs)
	if refs == nil {
		refs = []string{}
	}
	now := s.now()
	a := &Assessment{
		ID: s.newID(), TenantID: p.TenantID, SystemID: strings.TrimSpace(in.SystemID),
		Title: strings.TrimSpace(in.Title), FrameworkRefs: refs,
		State: StateDraft, Version: 1, Rev: 1,
		Risks: []Risk{}, SignOffs: []SignOff{}, Contributors: []string{p.UserID},
		CreatedBy: p.UserID, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.repo.Create(ctx, p, a, now); err != nil {
		return nil, err
	}
	return a.Clone(), nil
}

func (s *Service) Update(ctx context.Context, p Principal, id string, rev int, in UpdateInput) (*Assessment, error) {
	v := &validator{}
	v.text("title", in.Title, maxShortText, true)
	v.text("vulnerable_groups_note", in.VulnerableGroupsNote, maxLongText, false)
	if err := v.err(); err != nil {
		return nil, err
	}
	return s.edit(ctx, p, id, rev, func(a *Assessment) map[string]string {
		a.Title = strings.TrimSpace(in.Title)
		a.VulnerableGroupsNote = strings.TrimSpace(in.VulnerableGroupsNote)
		return map[string]string{"field": "title,vulnerable_groups_note"}
	})
}

func (s *Service) AddRisk(ctx context.Context, p Principal, id string, rev int, in RiskInput) (*Assessment, error) {
	r, err := s.buildRisk(in)
	if err != nil {
		return nil, err
	}
	r.ID = s.newID()
	return s.editChecked(ctx, p, id, rev, func(a *Assessment) (map[string]string, error) {
		if len(a.Risks) >= maxRisks {
			return nil, &ValidationError{[]string{fmt.Sprintf("at most %d risks per assessment", maxRisks)}}
		}
		a.Risks = append(a.Risks, r)
		return map[string]string{"risk_id": r.ID, "change": "risk_added"}, nil
	})
}

func (s *Service) ReplaceRisk(ctx context.Context, p Principal, id string, rev int, riskID string, in RiskInput) (*Assessment, error) {
	r, err := s.buildRisk(in)
	if err != nil {
		return nil, err
	}
	r.ID = riskID
	return s.editChecked(ctx, p, id, rev, func(a *Assessment) (map[string]string, error) {
		for i := range a.Risks {
			if a.Risks[i].ID == riskID {
				a.Risks[i] = r
				return map[string]string{"risk_id": riskID, "change": "risk_replaced"}, nil
			}
		}
		return nil, ErrNotFound
	})
}

// Submit freezes the draft and asks for sign-off. It refuses an assessment
// that does not yet meet the obligation (see completeness).
func (s *Service) Submit(ctx context.Context, p Principal, id string, rev int) (*Assessment, error) {
	return s.transition(ctx, p, id, rev, ActSubmit, func(a *Assessment) (map[string]string, error) {
		if err := s.completeness(a); err != nil {
			return nil, err
		}
		a.Contributors = addUnique(a.Contributors, p.UserID)
		return nil, nil
	})
}

// SignOff records an approval or rejection by a required role.
//
// Rules: the signer holds the role they sign as; the role is one of
// RequiredSignOffs and has not signed this version yet; the signer did not
// contribute to this version; one person signs at most once per version.
// A rejection needs a comment and sends the assessment back to draft.
func (s *Service) SignOff(ctx context.Context, p Principal, id string, rev int, in SignOffInput) (*Assessment, error) {
	if !slices.Contains(RequiredSignOffs, in.Role) || !p.Has(in.Role) {
		return nil, ErrForbidden
	}
	v := &validator{}
	v.text("comment", in.Comment, maxLongText, in.Decision == DecisionReject)
	if in.Decision != DecisionApprove && in.Decision != DecisionReject {
		v.add("decision must be approve or reject")
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	action := ActApprove
	if in.Decision == DecisionReject {
		action = ActReject
	}
	return s.transition(ctx, p, id, rev, action, func(a *Assessment) (map[string]string, error) {
		if slices.Contains(a.Contributors, p.UserID) {
			return nil, fmt.Errorf("%w: you contributed to this version and cannot sign it off", ErrForbidden)
		}
		for _, so := range a.SignOffs {
			if so.UserID == p.UserID {
				return nil, fmt.Errorf("%w: you already signed this version", ErrForbidden)
			}
			if so.Role == in.Role {
				return nil, fmt.Errorf("%w: role %s already signed this version", ErrConflict, in.Role)
			}
		}
		detail := map[string]string{"role": string(in.Role), "comment": strings.TrimSpace(in.Comment)}
		if in.Decision == DecisionReject {
			a.SignOffs = []SignOff{} // earlier approvals stay in the audit log
			return detail, nil
		}
		a.SignOffs = append(a.SignOffs, SignOff{
			Role: in.Role, UserID: p.UserID, Comment: strings.TrimSpace(in.Comment),
			ContentHash: a.ContentHash(), At: s.now().UTC(),
		})
		if allSigned(a.SignOffs) {
			a.State = StateApproved
		}
		return detail, nil
	})
}

// Reopen starts a new review cycle on an approved assessment, for example
// after a post-market monitoring finding (Art. 9(2)(c)).
func (s *Service) Reopen(ctx context.Context, p Principal, id string, rev int, reason string) (*Assessment, error) {
	v := &validator{}
	v.text("reason", reason, maxLongText, true)
	if err := v.err(); err != nil {
		return nil, err
	}
	return s.transition(ctx, p, id, rev, ActReopen, func(a *Assessment) (map[string]string, error) {
		a.Version++
		a.SignOffs = []SignOff{}
		a.Contributors = []string{}
		return map[string]string{"reason": strings.TrimSpace(reason)}, nil
	})
}

func (s *Service) Retire(ctx context.Context, p Principal, id string, rev int, reason string) (*Assessment, error) {
	v := &validator{}
	v.text("reason", reason, maxLongText, true)
	if err := v.err(); err != nil {
		return nil, err
	}
	return s.transition(ctx, p, id, rev, ActRetire, func(*Assessment) (map[string]string, error) {
		return map[string]string{"reason": strings.TrimSpace(reason)}, nil
	})
}

// ---- helpers ----

// transition is the single place where state changes: it checks the role,
// checks the state machine, runs fn and lets the repo write the audit event.
func (s *Service) transition(ctx context.Context, p Principal, id string, rev int, act Action,
	fn func(a *Assessment) (map[string]string, error)) (*Assessment, error) {
	if !mayPerform(p, act) {
		return nil, ErrForbidden
	}
	return s.repo.Mutate(ctx, p, id, rev, s.now(), func(a *Assessment) (Change, error) {
		next, ok := Next(a.State, act)
		if !ok {
			return Change{}, fmt.Errorf("%w: cannot %s when %s", ErrInvalidState, act, a.State)
		}
		a.State = next
		detail, err := fn(a)
		if err != nil {
			return Change{}, err
		}
		return Change{Action: act, Detail: detail}, nil
	})
}

func (s *Service) edit(ctx context.Context, p Principal, id string, rev int, fn func(a *Assessment) map[string]string) (*Assessment, error) {
	return s.editChecked(ctx, p, id, rev, func(a *Assessment) (map[string]string, error) { return fn(a), nil })
}

func (s *Service) editChecked(ctx context.Context, p Principal, id string, rev int, fn func(a *Assessment) (map[string]string, error)) (*Assessment, error) {
	return s.transition(ctx, p, id, rev, ActEdit, func(a *Assessment) (map[string]string, error) {
		d, err := fn(a)
		if err != nil {
			return nil, err
		}
		a.Contributors = addUnique(a.Contributors, p.UserID)
		return d, nil
	})
}

func (s *Service) buildRisk(in RiskInput) (Risk, error) {
	v := &validator{}
	v.text("hazard", in.Hazard, maxLongText, true)
	switch in.Source {
	case SourceIntendedUse, SourceForeseeableMisuse, SourcePostMarket:
	default:
		v.add("source must be intended_use, foreseeable_misuse or post_market")
	}
	v.list("affected_groups", in.AffectedGroups, maxGroups)
	v.score("inherent", in.Inherent)
	if in.Residual != nil {
		v.score("residual", *in.Residual)
		if in.Residual.Value() > in.Inherent.Value() {
			v.add("residual score cannot be higher than inherent score")
		}
	}
	v.text("acceptance_rationale", in.AcceptanceRationale, maxLongText, false)
	if len(in.Mitigations) > maxMitigation {
		v.add(fmt.Sprintf("at most %d mitigations per risk", maxMitigation))
	}
	ms := make([]Mitigation, 0, len(in.Mitigations))
	for i, m := range in.Mitigations {
		switch m.Type {
		case MitigationDesign, MitigationControl, MitigationInformation:
		default:
			v.add(fmt.Sprintf("mitigations[%d].type must be design, control or information", i))
		}
		v.text(fmt.Sprintf("mitigations[%d].description", i), m.Description, maxLongText, true)
		v.text(fmt.Sprintf("mitigations[%d].owner", i), m.Owner, maxShortText, true)
		ms = append(ms, Mitigation{ID: s.newID(), Type: m.Type,
			Description: strings.TrimSpace(m.Description), Owner: strings.TrimSpace(m.Owner)})
	}
	if err := v.err(); err != nil {
		return Risk{}, err
	}
	groups := cloneSlice(in.AffectedGroups)
	if groups == nil {
		groups = []string{}
	}
	r := Risk{Hazard: strings.TrimSpace(in.Hazard), Source: in.Source, AffectedGroups: groups,
		Inherent: in.Inherent, Mitigations: ms, AcceptanceRationale: strings.TrimSpace(in.AcceptanceRationale)}
	if in.Residual != nil {
		res := *in.Residual
		r.Residual = &res
	}
	return r, nil
}

// completeness is the "definition of done" for Article 9 / ISO 42001 6.1.2.
func (s *Service) completeness(a *Assessment) error {
	v := &validator{}
	if len(a.Risks) == 0 {
		v.add("at least one risk must be identified (Art. 9(2)(a))")
	}
	if strings.TrimSpace(a.VulnerableGroupsNote) == "" {
		v.add("vulnerable_groups_note is required (Art. 9(9))")
	}
	for i, r := range a.Risks {
		if r.Inherent.Value() > s.AcceptThreshold && len(r.Mitigations) == 0 {
			v.add(fmt.Sprintf("risks[%d]: inherent score %d needs at least one mitigation (Art. 9(5))", i, r.Inherent.Value()))
		}
		if r.Residual == nil {
			v.add(fmt.Sprintf("risks[%d]: residual risk not scored (Art. 9(5))", i))
			continue
		}
		if r.Residual.Value() > s.AcceptThreshold && r.AcceptanceRationale == "" {
			v.add(fmt.Sprintf("risks[%d]: residual score %d is above %d and needs an acceptance rationale (Art. 9(5))",
				i, r.Residual.Value(), s.AcceptThreshold))
		}
	}
	return v.err()
}

func allSigned(sos []SignOff) bool {
	for _, r := range RequiredSignOffs {
		if !slices.ContainsFunc(sos, func(so SignOff) bool { return so.Role == r }) {
			return false
		}
	}
	return true
}

func addUnique(xs []string, x string) []string {
	if slices.Contains(xs, x) {
		return xs
	}
	return append(xs, x)
}

type validator struct{ problems []string }

func (v *validator) add(msg string) { v.problems = append(v.problems, msg) }

func (v *validator) text(field, s string, max int, required bool) {
	switch {
	case !utf8.ValidString(s):
		v.add(field + " must be valid UTF-8")
	case required && strings.TrimSpace(s) == "":
		v.add(field + " is required")
	case utf8.RuneCountInString(s) > max:
		v.add(fmt.Sprintf("%s is longer than %d characters", field, max))
	}
}

func (v *validator) list(field string, xs []string, max int) {
	if len(xs) > max {
		v.add(fmt.Sprintf("%s has more than %d entries", field, max))
		return
	}
	for i, x := range xs {
		v.text(fmt.Sprintf("%s[%d]", field, i), x, maxShortText, true)
	}
}

func (v *validator) score(field string, sc Score) {
	if sc.Likelihood < 1 || sc.Likelihood > 5 || sc.Severity < 1 || sc.Severity > 5 {
		v.add(field + " likelihood and severity must be 1..5")
	}
}

func (v *validator) err() error {
	if len(v.problems) == 0 {
		return nil
	}
	return &ValidationError{Problems: v.problems}
}
