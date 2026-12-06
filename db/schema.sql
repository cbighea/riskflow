-- Postgres schema for the production Repo (the demo uses the in-memory store).
-- The application connects as riskflow_app, which is NOT the table owner, so
-- row-level security and the revoked privileges below apply to it.

CREATE TYPE assessment_state AS ENUM ('draft', 'in_review', 'approved', 'retired');

CREATE TABLE assessments (
    tenant_id   text             NOT NULL,
    id          text             NOT NULL,
    system_id   text             NOT NULL,
    state       assessment_state NOT NULL,
    version     int              NOT NULL CHECK (version >= 1),
    rev         int              NOT NULL CHECK (rev >= 1),
    doc         jsonb            NOT NULL,  -- risks, mitigations, sign-offs, contributors
    created_by  text             NOT NULL,
    created_at  timestamptz      NOT NULL,
    updated_at  timestamptz      NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX assessments_by_system ON assessments (tenant_id, system_id);

-- One row per tenant: the head of its audit chain. Mutate locks this row
-- (SELECT ... FOR UPDATE) so seq numbers have no gaps and no forks.
CREATE TABLE audit_heads (
    tenant_id text   PRIMARY KEY,
    seq       bigint NOT NULL,
    hash      text   NOT NULL
);

CREATE TABLE audit_events (
    tenant_id     text        NOT NULL,
    seq           bigint      NOT NULL,
    assessment_id text        NOT NULL,
    actor         text        NOT NULL,
    actor_roles   text[]      NOT NULL,
    action        text        NOT NULL,
    from_state    assessment_state,
    to_state      assessment_state NOT NULL,
    version       int         NOT NULL,
    rev           int         NOT NULL,
    content_hash  text        NOT NULL,
    detail        jsonb,
    at            timestamptz NOT NULL,
    prev_hash     text        NOT NULL,
    hash          text        NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    UNIQUE (tenant_id, hash)
);

-- Append-only: no UPDATE, DELETE or TRUNCATE, even by mistake in app code.
CREATE FUNCTION audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END $$;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_immutable();

-- Tenant isolation in the database as a second line behind the app code.
-- The Repo runs SET LOCAL app.tenant_id = $1 at the start of each transaction.
ALTER TABLE assessments  ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_heads  ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON assessments
    USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON audit_events
    USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON audit_heads
    USING (tenant_id = current_setting('app.tenant_id', true));

REVOKE ALL ON assessments, audit_events, audit_heads FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON assessments  TO riskflow_app;
GRANT SELECT, INSERT          ON audit_events TO riskflow_app;
GRANT SELECT, INSERT, UPDATE ON audit_heads  TO riskflow_app;

-- Mutate, in one transaction:
--   BEGIN;
--   SET LOCAL app.tenant_id = $tenant;
--   SELECT doc, rev, state FROM assessments WHERE tenant_id=$t AND id=$id FOR UPDATE;
--   -- rev <> expected  -> ROLLBACK, 412
--   -- apply the change in Go (same code as MemStore)
--   UPDATE assessments SET ..., rev = rev + 1 WHERE tenant_id=$t AND id=$id AND rev=$expected;
--   SELECT seq, hash FROM audit_heads WHERE tenant_id=$t FOR UPDATE;
--   INSERT INTO audit_events (...) VALUES (... seq+1, prev_hash = head.hash, hash = newEvent(...));
--   UPDATE audit_heads SET seq = seq + 1, hash = $new_hash WHERE tenant_id=$t;
--   COMMIT;
-- Periodically anchor each tenant's head hash outside the database (e.g. an
-- object-locked S3 bucket) so a DB superuser cannot silently rewrite history.
