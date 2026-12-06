// Package risk implements the risk-management workflow required by
// EU AI Act Article 9 (risk management system for high-risk AI) and
// ISO/IEC 42001 clause 6.1.2 (AI risk assessment).
//
// The package is storage- and transport-agnostic: the HTTP layer lives in
// internal/httpapi and persistence sits behind the Repo interface.
package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// State is the lifecycle state of a risk assessment.
type State string

const (
	StateDraft    State = "draft"     // assessor identifies, scores and mitigates risks
	StateInReview State = "in_review" // frozen; waiting for the required sign-offs
	StateApproved State = "approved"  // all required roles signed this exact content
	StateRetired  State = "retired"   // terminal: AI system withdrawn
)

// Role is a risk-team role. A principal can hold several roles, but the
// sign-off rules stop one person from approving their own work or signing twice.
type Role string

const (
	RoleAssessor   Role = "assessor"   // writes the assessment
	RoleRiskOwner  Role = "risk_owner" // accountable for accepting residual risk
	RoleCompliance Role = "compliance" // checks the assessment against the obligation
	RoleAuditor    Role = "auditor"    // read-only, including the audit trail
	RoleAdmin      Role = "admin"      // can retire an assessment
)

// RequiredSignOffs are the roles that must approve before an assessment is approved.
var RequiredSignOffs = []Role{RoleRiskOwner, RoleCompliance}

// Principal is the authenticated caller. TenantID always comes from the
// credential, never from the request body.
type Principal struct {
	UserID   string `json:"user_id"`
	TenantID string `json:"tenant_id"`
	Roles    []Role `json:"roles"`
}

// Has reports whether the principal holds role r.
func (p Principal) Has(r Role) bool {
	for _, x := range p.Roles {
		if x == r {
			return true
		}
	}
	return false
}

// Source says where a risk comes from (Art. 9(2)(a)-(c)).
type Source string

const (
	SourceIntendedUse       Source = "intended_use"       // Art. 9(2)(a)
	SourceForeseeableMisuse Source = "foreseeable_misuse" // Art. 9(2)(b)
	SourcePostMarket        Source = "post_market"        // Art. 9(2)(c), from monitoring data
)

// MitigationType follows the order of preference in Art. 9(5).
type MitigationType string

const (
	MitigationDesign      MitigationType = "design"      // Art. 9(5)(a) eliminate/reduce by design
	MitigationControl     MitigationType = "control"     // Art. 9(5)(b) mitigation and control measures
	MitigationInformation MitigationType = "information" // Art. 9(5)(c) information and training for deployers
)

// Score is a 1..5 likelihood x 1..5 severity rating.
type Score struct {
	Likelihood int `json:"likelihood"`
	Severity   int `json:"severity"`
}

// Value is the risk score, 1..25.
func (s Score) Value() int { return s.Likelihood * s.Severity }

// Mitigation is a measure taken against one risk.
type Mitigation struct {
	ID          string         `json:"id"`
	Type        MitigationType `json:"type"`
	Description string         `json:"description"`
	Owner       string         `json:"owner"`
}

// Risk is one identified hazard with its inherent and residual scores.
type Risk struct {
	ID             string       `json:"id"`
	Hazard         string       `json:"hazard"`
	Source         Source       `json:"source"`
	AffectedGroups []string     `json:"affected_groups"`
	Inherent       Score        `json:"inherent"`
	Mitigations    []Mitigation `json:"mitigations"`
	// Residual is nil until the assessor has scored the risk after mitigation.
	Residual *Score `json:"residual,omitempty"`
	// AcceptanceRationale is required when the residual score is above the
	// acceptance threshold (Art. 9(5): residual risk must be judged acceptable).
	AcceptanceRationale string `json:"acceptance_rationale,omitempty"`
}

// Decision is a reviewer's verdict.
type Decision string

const (
	DecisionApprove Decision = "approve"
	DecisionReject  Decision = "reject"
)

// SignOff is a reviewer's approval, bound to the hash of the content they saw.
type SignOff struct {
	Role        Role      `json:"role"`
	UserID      string    `json:"user_id"`
	Comment     string    `json:"comment,omitempty"`
	ContentHash string    `json:"content_hash"`
	At          time.Time `json:"at"`
}

// Assessment is the risk assessment for one AI system. Version counts review
// cycles (Art. 9(2): a continuous, iterative process); Rev counts every change
// and is used for optimistic concurrency.
type Assessment struct {
	ID            string   `json:"id"`
	TenantID      string   `json:"tenant_id"`
	SystemID      string   `json:"system_id"`
	Title         string   `json:"title"`
	FrameworkRefs []string `json:"framework_refs"`
	State         State    `json:"state"`
	Version       int      `json:"version"`
	Rev           int      `json:"rev"`
	// VulnerableGroupsNote records whether the system is likely to affect
	// minors or other vulnerable groups (Art. 9(9)). Required before submit.
	VulnerableGroupsNote string    `json:"vulnerable_groups_note"`
	Risks                []Risk    `json:"risks"`
	SignOffs             []SignOff `json:"sign_offs"`
	// Contributors are the users who changed the content of the current
	// version; none of them may sign it off (segregation of duties).
	Contributors []string  `json:"contributors"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ContentHash is a SHA-256 over the reviewable content of the assessment.
// A sign-off records it, so the evidence says exactly what was approved.
func (a *Assessment) ContentHash() string {
	content := struct {
		ID                   string   `json:"id"`
		SystemID             string   `json:"system_id"`
		Title                string   `json:"title"`
		FrameworkRefs        []string `json:"framework_refs"`
		Version              int      `json:"version"`
		VulnerableGroupsNote string   `json:"vulnerable_groups_note"`
		Risks                []Risk   `json:"risks"`
	}{a.ID, a.SystemID, a.Title, a.FrameworkRefs, a.Version, a.VulnerableGroupsNote, a.Risks}
	b, err := json.Marshal(content)
	if err != nil {
		panic(err) // only plain types: cannot fail
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Clone returns a deep copy, so callers never share slices with the store.
// nil and empty slices are kept apart so ContentHash is stable across copies.
func (a *Assessment) Clone() *Assessment {
	c := *a
	c.FrameworkRefs = cloneSlice(a.FrameworkRefs)
	c.SignOffs = cloneSlice(a.SignOffs)
	c.Contributors = cloneSlice(a.Contributors)
	c.Risks = cloneSlice(a.Risks)
	for i := range c.Risks {
		c.Risks[i] = c.Risks[i].clone()
	}
	return &c
}

func (r Risk) clone() Risk {
	c := r
	c.AffectedGroups = cloneSlice(r.AffectedGroups)
	c.Mitigations = cloneSlice(r.Mitigations)
	if r.Residual != nil {
		res := *r.Residual
		c.Residual = &res
	}
	return c
}

func cloneSlice[T any](s []T) []T {
	if s == nil {
		return nil
	}
	return append(make([]T, 0, len(s)), s...)
}
