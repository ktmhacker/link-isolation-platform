-- SR-AUD-03: the audit log is write-only from the application's DB role.
--
-- The hash chain in ilip.audit.chain makes tampering *detectable*. This file is
-- the half that makes it *hard*: the role the API connects as can INSERT and
-- SELECT audit rows and has no UPDATE or DELETE at all. An application-level
-- bug, an injected statement, or an operator with the app's credentials cannot
-- rewrite history, because the grant to do so does not exist.
--
-- Two layers, deliberately:
--
--   1. Grants. The primary control. `ilip_app` is never given UPDATE/DELETE.
--   2. A trigger that raises on UPDATE/DELETE regardless of who is asking.
--      This catches the case the grants cannot: a future migration that says
--      GRANT ALL, or a superuser session that means well. It is not a defence
--      against a determined superuser — nothing in the database is, since they
--      can drop the trigger — but it turns a silent privilege mistake into a
--      loud failure, which is what actually goes wrong in practice.
--
-- Retention (SR-AUD-04) needs deletes that this forbids. That is intentional:
-- pruning is a privileged, out-of-band operation run as the owner with the
-- trigger explicitly disabled, after anchoring a checkpoint — see
-- `head_checkpoint` in ilip/audit/chain.py. Retention that the application
-- itself could perform would be indistinguishable from an attacker using the
-- application to erase their tracks.

BEGIN;

-- The primary key is (tenant_id, seq), not seq alone. The hash chain is per
-- tenant — each starts at sequence 0 with the genesis prev_hash — so a global
-- sequence would make the second tenant's first entry collide with the first
-- tenant's. Single-tenant deployments (D-01) never reach that, which is exactly
-- why it has to be right in the schema rather than in practice.
CREATE TABLE IF NOT EXISTS audit_event (
    seq               BIGINT      NOT NULL,
    tenant_id         TEXT        NOT NULL,
    actor_type        TEXT        NOT NULL CHECK (actor_type IN ('user', 'machine', 'system')),
    actor_id          TEXT        NOT NULL,
    action            TEXT        NOT NULL,
    outcome           TEXT        NOT NULL CHECK (outcome IN ('success', 'failure')),
    target_type       TEXT        NOT NULL,
    target_id         TEXT        NOT NULL,
    trace_id          TEXT        NOT NULL,
    device_id         TEXT,
    logon_session_id  TEXT,
    at                TIMESTAMPTZ NOT NULL,
    metadata          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    prev_hash         CHAR(64)    NOT NULL,
    entry_hash        CHAR(64)    NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    -- Global rather than per tenant: the hash covers the tenant id, so two
    -- tenants cannot legitimately produce the same one, and a collision across
    -- them would mean the encoding is not injective.
    CONSTRAINT audit_event_entry_hash_unique UNIQUE (entry_hash)
);

-- The queries an investigation actually runs: everything a principal did, and
-- everything that happened on a device, both bounded by time.
CREATE INDEX IF NOT EXISTS audit_event_actor_at_idx
    ON audit_event (tenant_id, actor_id, at DESC);
CREATE INDEX IF NOT EXISTS audit_event_device_at_idx
    ON audit_event (tenant_id, device_id, at DESC);
CREATE INDEX IF NOT EXISTS audit_event_trace_idx
    ON audit_event (trace_id);

CREATE OR REPLACE FUNCTION audit_event_is_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'audit_event is append-only (SR-AUD-03): % is not permitted', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

-- Dropped and recreated rather than guarded: `CREATE TRIGGER IF NOT EXISTS` does
-- not exist, and a re-run that silently skipped the trigger would leave the
-- table unprotected while reporting success.
DROP TRIGGER IF EXISTS audit_event_no_update ON audit_event;
CREATE TRIGGER audit_event_no_update
    BEFORE UPDATE ON audit_event
    FOR EACH ROW EXECUTE FUNCTION audit_event_is_append_only();

DROP TRIGGER IF EXISTS audit_event_no_delete ON audit_event;
CREATE TRIGGER audit_event_no_delete
    BEFORE DELETE ON audit_event
    FOR EACH ROW EXECUTE FUNCTION audit_event_is_append_only();

-- The application role. Created here so a deployment cannot forget it and fall
-- back to connecting as the owner, which would make every control above moot.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ilip_app') THEN
        CREATE ROLE ilip_app NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON audit_event FROM PUBLIC;
REVOKE ALL ON audit_event FROM ilip_app;
GRANT INSERT, SELECT ON audit_event TO ilip_app;

COMMIT;
