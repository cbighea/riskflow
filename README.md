# riskflow

A Go backend that turns the AI risk-management obligation in **EU AI Act Article 9** and **ISO/IEC 42001 clause 6.1.2** into a workflow for a risk team. Each assessment moves through set states, needs sign-off from two roles, and every change is written to a tamper-evident audit trail.

- Standard library only, with no third-party dependencies
- Multi-tenant, with role-based access and segregation of duties
- Append-only, hash-chained audit log that can be verified
- Optimistic concurrency, so a reviewer always signs the exact version they read

> **Status:** the domain logic and HTTP API are complete and tested. The server currently runs with an in-memory store and demo users only. A Postgres schema is included (`db/schema.sql`), but the Postgres `Repo` and the OIDC authenticator are not implemented yet. See [Roadmap](#roadmap).

## Quick start

Requires Go 1.27 or later. Build with the latest patch release (1.27.4 at the time of writing), because earlier 1.27 releases have known standard-library vulnerabilities. The demo script also needs `curl` and `jq`.

```bash
go test -race ./...     # run all tests
./scripts/demo.sh       # walk one assessment through the whole workflow over HTTP
```

To run the server yourself:

```bash
go run ./cmd/riskd -demo
```

At startup, `-demo` creates five users with random bearer tokens and prints them as shell `export` lines (`TOKEN_ASSESSOR`, `TOKEN_RISK_OWNER`, `TOKEN_COMPLIANCE`, `TOKEN_AUDITOR`, `TOKEN_OTHER_TENANT`, plus `RISKD`). The server listens on `127.0.0.1:8080` by default. Change it with `-addr`.

```bash
curl -s -X POST "$RISKD/v1/assessments" \
  -H "Authorization: Bearer $TOKEN_ASSESSOR" \
  -H 'Content-Type: application/json' \
  -d '{"system_id":"cv-screener","title":"CV screening model","framework_refs":["EU-AI-Act:Art9","ISO42001:6.1.2"]}'
```

## Project layout

```
cmd/riskd/          HTTP server entry point (demo mode)
internal/risk/      domain: model, state machine, workflow rules, audit chain, in-memory store
internal/httpapi/   JSON HTTP API, bearer-token auth, error mapping
db/schema.sql       Postgres schema: row-level security, append-only audit table
scripts/demo.sh     end-to-end walkthrough with curl
```

The `risk` package knows nothing about HTTP or SQL. Persistence sits behind the `Repo` interface and authentication behind the `Authenticator` interface.

## How the regulation maps to the code

| Obligation | What the code enforces | Where |
|---|---|---|
| Art. 9(1)-(2): a documented, continuous, iterative process | Assessments have versions. `reopen` starts a new review cycle, and every cycle keeps its full history | `Service.Reopen`, `Assessment.Version` |
| Art. 9(2)(a)-(b), 42001 6.1.2(c): identify risks from intended use and foreseeable misuse | Each risk needs a `source`. Submitting with no risks is refused | `Risk.Source`, `completeness` |
| Art. 9(2)(c): risks found by post-market monitoring | `source = post_market`, and `reopen` with a recorded reason | `SourcePostMarket` |
| 42001 6.1.2(d): analyse likelihood and consequences | 1-5 likelihood × 1-5 severity, scored before (inherent) and after mitigation (residual) | `Score` |
| Art. 9(5)(a)-(c): measures in order of preference | A mitigation's `type` is `design`, `control` or `information` | `MitigationType` |
| Art. 9(5): residual risk must be judged acceptable | Residual above the threshold needs a written rationale. Inherent above it needs a mitigation. Residual cannot be higher than inherent | `completeness`, `buildRisk` |
| Art. 9(9): minors and other vulnerable groups | Submitting without a `vulnerable_groups_note` is refused | `completeness` |
| 42001 6.1.2(e) / 7.5: evaluate, decide, keep documented information | Two-role sign-off bound to a content hash, and an append-only hash-chained audit log | `SignOff`, `audit.go` |

All completeness rules live in one function (`completeness`). When submit is refused, the API returns every problem at once, so a UI can show them as a checklist.

## Workflow

```mermaid
stateDiagram-v2
    [*] --> draft: create (assessor)
    draft --> draft: edit (assessor)
    draft --> in_review: submit (assessor, must pass completeness)
    in_review --> in_review: approve (first required role)
    in_review --> approved: approve (last required role)
    in_review --> draft: reject (risk_owner / compliance, comment required)
    approved --> draft: reopen (assessor / risk_owner, reason required, version+1)
    draft --> retired: retire (admin)
    approved --> retired: retire (admin)
```

The whole state machine is one map in `internal/risk/workflow.go`, and the permissions are a second map next to it.

### Roles

| Role | Can |
|---|---|
| `assessor` | create, edit, submit, reopen |
| `risk_owner` | sign off, reject, reopen |
| `compliance` | sign off, reject, read the audit trail |
| `auditor` | read only, including the audit trail |
| `admin` | retire, read the audit trail |

### Sign-off rules

1. An assessment becomes `approved` only when both `risk_owner` and `compliance` have approved the same version.
2. The signer must hold the role they sign as.
3. **Segregation of duties:** anyone who changed or submitted the current version cannot sign it, even if they hold the role.
4. One person signs at most once per version, so someone who holds both roles cannot approve alone.
5. Each sign-off stores the `content_hash` of what was signed. Content is frozen while `in_review` and `approved`.
6. A rejection needs a comment. It clears the sign-offs and sends the assessment back to `draft`. The earlier approvals stay in the audit log.

## API

Every route needs `Authorization: Bearer <token>`. Every write needs `If-Match: "<rev>"`, and every assessment response sets `ETag: "<rev>"`.

| Method | Path | Roles | Notes |
|---|---|---|---|
| POST | `/v1/assessments` | assessor | create; returns 201 |
| GET | `/v1/assessments` | any role in the tenant | list |
| GET | `/v1/assessments/{id}` | any role in the tenant | 404 for another tenant's id |
| PUT | `/v1/assessments/{id}` | assessor | title, vulnerable-groups note |
| POST | `/v1/assessments/{id}/risks` | assessor | add a risk (draft only) |
| PUT | `/v1/assessments/{id}/risks/{riskID}` | assessor | replace a risk (draft only) |
| POST | `/v1/assessments/{id}/submit` | assessor | 422 with a `problems` list if incomplete |
| POST | `/v1/assessments/{id}/signoffs` | risk_owner, compliance | `{"role", "decision": "approve" \| "reject", "comment"}` |
| POST | `/v1/assessments/{id}/reopen` | assessor, risk_owner | `{"reason"}` |
| POST | `/v1/assessments/{id}/retire` | admin | `{"reason"}` |
| GET | `/v1/assessments/{id}/audit` | auditor, compliance, admin | audit events for one assessment |
| GET | `/v1/audit/verify` | auditor, compliance, admin | recompute the tenant's hash chain |

| Status | Meaning |
|---|---|
| 401 | missing or invalid token |
| 403 | missing role, or blocked by segregation of duties |
| 404 | not found, or belongs to another tenant |
| 409 | action not allowed in the current state |
| 412 | stale `If-Match` rev: reload and retry |
| 413 | body larger than 64 KiB |
| 422 | validation failed (`problems` lists every issue) |
| 428 | `If-Match` header missing |

## Audit trail

- **Complete by construction.** `Repo.Mutate` is the only way to change an assessment. It saves the change and appends the audit event together (one lock in memory, one transaction in Postgres). A refused action writes nothing.
- **Tamper-evident.** Each event stores `hash = SHA-256(event without its hash)` and `prev_hash`, the hash of the tenant's previous event. `VerifyChain` detects edited, deleted, reordered and backdated events. Re-hashing an edited event does not hide it, because the next event's `prev_hash` no longer matches.
- **Protected in the database.** In `db/schema.sql`, triggers block `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events`, and the application role has no grants for them. Anchoring each tenant's head hash outside the database (for example in WORM storage) also stops a database superuser from rewriting history unseen.
- **Each event records** who acted, under which roles, the action, the state change, version, rev, the content hash after the change, and details such as the reason, comment or risk id.

## Security

- **Tenant isolation.** The tenant always comes from the credential and is never read from the body, path or query. Unknown JSON fields are rejected, so a `tenant_id` in a body returns 400. Another tenant's ids return 404, not 403, so whether they exist is not revealed. The Postgres schema adds row-level security as a second layer.
- **Authorization** is deny-by-default and checked in the service layer, not in the handlers, so any future transport goes through the same checks.
- **Input limits.** Bodies are capped at 64 KiB, and trailing JSON is rejected. Enums, score ranges, UTF-8 validity, text lengths and list sizes are checked, with at most 200 risks per assessment and 50 mitigations per risk.
- **Credentials.** There are no hard-coded tokens. Demo tokens are random on every start, and the server keeps only their SHA-256 hashes. In production, an OIDC/JWT verifier plugs in behind the `Authenticator` interface.
- **Responses.** Internal errors are logged and returned as a generic 500. Responses set `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` and a restrictive `Content-Security-Policy`. The server sets read, write, idle and header timeouts and caps header size.
- **Integrity.** Optimistic locking prevents lost updates, sign-offs are bound to a content hash, and the audit chain makes tampering visible.

Not included yet: rate limiting, request IDs in logs, and TLS (expected to be terminated at the ingress).

## Testing

```bash
go test -race ./...
```

| Test | What it checks |
|---|---|
| `TestTransitionTable` | the state machine matches the specification for every state and action pair |
| `TestInvariantsUnderRandomWorkflows` | 500 seeded random runs, with several principals (including another tenant and a user holding every role), random actions and stale revs. After every step it checks that each success wrote exactly one audit event, the chain verifies, approved means both roles signed, no contributor signed, and sign-offs match the content hash. It also asserts that every state was reached, so it cannot pass by doing nothing |
| `TestAuditTamperDetection` | edits, deletions, reordering and re-hashing are all detected |
| `TestConcurrentWritesOneWinner` | concurrent writes on the same rev produce one winner and one audit event |
| `TestSegregationOfDuties`, `TestTenantIsolation`, `TestRolePermissions`, ... | the individual rules |
| `TestHTTPGuards`, `TestHTTPAuditVerify` | the HTTP layer: auth, `If-Match`, body limits, status codes |

## Roadmap

1. A Postgres `Repo`, with one contract test suite run against both the in-memory store and Postgres.
2. An OIDC `Authenticator` that maps identity-provider groups to roles.
3. Scheduled chain verification with alerting, and anchoring head hashes in external storage.
4. Linking risks to controls and evidence (ISO/IEC 42001 6.1.3 / Annex A), and to post-market monitoring incidents that suggest a `reopen`.
5. A sign-off policy that each tenant can configure (for example, adding a data protection officer when the affected groups include minors).
