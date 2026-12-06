package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// AuditEvent is one entry in a tenant's append-only, hash-chained audit log.
// Hash = SHA-256(JSON of the event with Hash empty), and PrevHash is the Hash
// of the tenant's previous event, so editing, deleting or reordering any past
// event breaks every hash after it.
type AuditEvent struct {
	Seq          int64             `json:"seq"` // 1, 2, 3 ... per tenant, no gaps
	TenantID     string            `json:"tenant_id"`
	AssessmentID string            `json:"assessment_id"`
	Actor        string            `json:"actor"`
	ActorRoles   []Role            `json:"actor_roles"`
	Action       Action            `json:"action"`
	FromState    State             `json:"from_state,omitempty"`
	ToState      State             `json:"to_state"`
	Version      int               `json:"version"`
	Rev          int               `json:"rev"`
	ContentHash  string            `json:"content_hash"` // assessment content after the action
	Detail       map[string]string `json:"detail,omitempty"`
	At           time.Time         `json:"at"`
	PrevHash     string            `json:"prev_hash"`
	Hash         string            `json:"hash"`
}

// Change is what a mutation reports for the audit log; the store fills in
// who, when, the states and the chain.
type Change struct {
	Action Action
	Detail map[string]string
}

func (e AuditEvent) computeHash() string {
	e.Hash = ""
	b, err := json.Marshal(e) // struct fields in fixed order, map keys sorted
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// newEvent builds the next event in a chain whose last event is prev (nil for
// the first). Any Repo implementation should build events with it.
func newEvent(prev *AuditEvent, p Principal, before *Assessment, after *Assessment, ch Change, at time.Time) AuditEvent {
	e := AuditEvent{
		Seq:          1,
		TenantID:     after.TenantID,
		AssessmentID: after.ID,
		Actor:        p.UserID,
		ActorRoles:   cloneSlice(p.Roles),
		Action:       ch.Action,
		ToState:      after.State,
		Version:      after.Version,
		Rev:          after.Rev,
		ContentHash:  after.ContentHash(),
		Detail:       ch.Detail,
		// Microsecond UTC so the hash survives a round trip through Postgres.
		At: at.UTC().Truncate(time.Microsecond),
	}
	if before != nil {
		e.FromState = before.State
	}
	if prev != nil {
		e.Seq = prev.Seq + 1
		e.PrevHash = prev.Hash
	}
	e.Hash = e.computeHash()
	return e
}

// VerifyChain checks one tenant's full log, in order. It returns the first
// break it finds, naming the sequence number.
func VerifyChain(events []AuditEvent) error {
	prevHash := ""
	for i, e := range events {
		if want := int64(i + 1); e.Seq != want {
			return fmt.Errorf("audit chain broken: event %d has seq %d (gap or reorder)", want, e.Seq)
		}
		if e.PrevHash != prevHash {
			return fmt.Errorf("audit chain broken at seq %d: prev_hash does not match", e.Seq)
		}
		if e.computeHash() != e.Hash {
			return fmt.Errorf("audit chain broken at seq %d: event content was altered", e.Seq)
		}
		prevHash = e.Hash
	}
	return nil
}
