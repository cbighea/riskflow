package risk

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Repo persists assessments and their audit log.
//
// Its one hard rule: a change to an assessment and its audit event are
// written together or not at all. Mutate is the only way to change an
// assessment, so no code path can change state without an audit event.
// A Postgres implementation does this in one transaction (see db/schema.sql).
type Repo interface {
	Create(ctx context.Context, p Principal, a *Assessment, at time.Time) error
	Get(ctx context.Context, tenantID, id string) (*Assessment, error)
	List(ctx context.Context, tenantID string) ([]*Assessment, error)
	// Mutate loads the assessment, checks Rev == expectedRev, runs fn on a
	// copy and, if fn succeeds, saves the copy with Rev+1 and appends the
	// audit event. If fn fails nothing is written.
	Mutate(ctx context.Context, p Principal, id string, expectedRev int, at time.Time,
		fn func(a *Assessment) (Change, error)) (*Assessment, error)
	// Audit returns the tenant's log in order, optionally for one assessment.
	Audit(ctx context.Context, tenantID, assessmentID string) ([]AuditEvent, error)
}

// MemStore is an in-memory Repo for tests and the demo. One mutex makes each
// Mutate atomic, which stands in for a database transaction.
type MemStore struct {
	mu    sync.Mutex
	items map[storeKey]*Assessment
	logs  map[string][]AuditEvent // tenant -> chain
}

type storeKey struct{ tenant, id string }

// NewMemStore returns an empty store.
func NewMemStore() *MemStore {
	return &MemStore{items: map[storeKey]*Assessment{}, logs: map[string][]AuditEvent{}}
}

func (m *MemStore) Create(_ context.Context, p Principal, a *Assessment, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := storeKey{a.TenantID, a.ID}
	if _, dup := m.items[k]; dup {
		return ErrConflict
	}
	c := a.Clone()
	m.items[k] = c
	m.appendLocked(p, nil, c, Change{Action: ActCreate}, at)
	return nil
}

func (m *MemStore) Get(_ context.Context, tenantID, id string) (*Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.items[storeKey{tenantID, id}]
	if !ok {
		return nil, ErrNotFound
	}
	return a.Clone(), nil
}

func (m *MemStore) List(_ context.Context, tenantID string) ([]*Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []*Assessment{}
	for k, a := range m.items {
		if k.tenant == tenantID {
			out = append(out, a.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) Mutate(_ context.Context, p Principal, id string, expectedRev int, at time.Time,
	fn func(a *Assessment) (Change, error)) (*Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := storeKey{p.TenantID, id} // tenant comes from the principal only
	cur, ok := m.items[k]
	if !ok {
		return nil, ErrNotFound
	}
	if cur.Rev != expectedRev {
		return nil, ErrStale
	}
	next := cur.Clone()
	ch, err := fn(next)
	if err != nil {
		return nil, err
	}
	next.Rev = cur.Rev + 1
	next.UpdatedAt = at
	m.items[k] = next
	m.appendLocked(p, cur, next, ch, at)
	return next.Clone(), nil
}

func (m *MemStore) Audit(_ context.Context, tenantID, assessmentID string) ([]AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []AuditEvent{}
	for _, e := range m.logs[tenantID] {
		if assessmentID == "" || e.AssessmentID == assessmentID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *MemStore) appendLocked(p Principal, before, after *Assessment, ch Change, at time.Time) {
	log := m.logs[after.TenantID]
	var prev *AuditEvent
	if len(log) > 0 {
		prev = &log[len(log)-1]
	}
	m.logs[after.TenantID] = append(log, newEvent(prev, p, before, after, ch, at))
}
