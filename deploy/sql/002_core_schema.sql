-- M3 core schema: identity storage, the device-usage timeline, and intake.
--
-- Mirrors `src/ilip/db/tables.py`, which is what the application binds against.
-- `tests/unit/db/test_schema_matches_migrations.py` compares the two, because a
-- schema that has drifted from its migration passes every test and fails in
-- production — the worst available arrangement.
--
-- The grants at the bottom are the point of the file as much as the tables are.
-- `ilip_app` gets SELECT, INSERT and UPDATE, and **no DELETE anywhere**. Nothing
-- the API does requires one: sessions are revoked by setting a column, devices
-- are retired by setting a column, submissions are never removed. Retention
-- (SR-AUD-04 and the idempotency-key window) is a privileged out-of-band job run
-- as the owner, for the same reason the audit log's is — a retention capability
-- the application holds is indistinguishable, from the outside, from an attacker
-- using the application to erase their tracks.
--
-- `audit_event` is created by 001_audit_append_only.sql, which also carries the
-- trigger and the narrower grant. It is deliberately not repeated here.

BEGIN;

CREATE TABLE IF NOT EXISTS device (
    device_id           TEXT        PRIMARY KEY,
    tenant_id           TEXT        NOT NULL,
    -- The three durable identifiers, in resolution order. Nullable because an
    -- endpoint reports what it can see.
    enrollment_id       TEXT,
    machine_sid         TEXT,
    hardware_uuid       TEXT,
    serial              TEXT,
    asset_tag           TEXT,
    -- Display only, and deliberately unindexed: an index here is an invitation
    -- to look a device up by name, which is the mistake SR-ATTR-02 exists to
    -- stop.
    hostname            TEXT,
    os_build            TEXT,
    pubkey_fingerprint  TEXT        NOT NULL,
    enrolled_at         TIMESTAMPTZ NOT NULL,
    status              TEXT        NOT NULL,
    retired_at          TIMESTAMPTZ,
    CONSTRAINT device_status_known CHECK (status IN ('enrolled', 'suspended', 'retired')),
    -- A fingerprint identifies exactly one device, or the client-certificate
    -- authentication arriving in M4 has nothing to stand on.
    CONSTRAINT device_fingerprint_unique UNIQUE (pubkey_fingerprint)
);

CREATE INDEX IF NOT EXISTS device_tenant_enrollment_idx ON device (tenant_id, enrollment_id);
CREATE INDEX IF NOT EXISTS device_tenant_sid_idx        ON device (tenant_id, machine_sid);
CREATE INDEX IF NOT EXISTS device_tenant_uuid_idx       ON device (tenant_id, hardware_uuid);


CREATE TABLE IF NOT EXISTS enrollment_credential (
    credential_id  TEXT        PRIMARY KEY,
    tenant_id      TEXT        NOT NULL,
    kind           TEXT        NOT NULL,
    issued_by      TEXT        NOT NULL,
    issued_at      TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ,
    -- A hash. The grant itself exists exactly once, in the hand it was given to.
    secret_hash    TEXT        NOT NULL,
    CONSTRAINT enrollment_kind_known CHECK (kind IN ('admin_issued', 'mdm_derived'))
);


CREATE TABLE IF NOT EXISTS device_session (
    session_id        TEXT        PRIMARY KEY,
    tenant_id         TEXT        NOT NULL,
    device_id         TEXT        NOT NULL,
    identity_id       TEXT        NOT NULL,
    logon_session_id  TEXT        NOT NULL,
    logon_type        TEXT        NOT NULL,
    started_at        TIMESTAMPTZ NOT NULL,
    -- NULL means still open. Never rewritten once set: the interval is the
    -- answer to a question about the past (SR-ATTR-03).
    ended_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS device_session_device_started_idx
    ON device_session (tenant_id, device_id, started_at);
CREATE INDEX IF NOT EXISTS device_session_identity_idx
    ON device_session (tenant_id, identity_id, started_at);


CREATE TABLE IF NOT EXISTS api_token (
    token_id      TEXT        PRIMARY KEY,
    tenant_id     TEXT        NOT NULL,
    environment   TEXT        NOT NULL,
    -- The lookup half. Non-secret by construction; see ilip/identity/tokens.py.
    key_id        TEXT        NOT NULL,
    secret_hash   TEXT        NOT NULL,
    role          TEXT        NOT NULL,
    scopes        JSONB       NOT NULL,
    subject_id    TEXT        NOT NULL,
    issued_by     TEXT        NOT NULL,
    issued_at     TIMESTAMPTZ NOT NULL,
    -- SR-ID-03: expiry is mandatory. A token with no expiry should be
    -- unrepresentable, not merely discouraged.
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    ip_allowlist  JSONB       NOT NULL,
    last_used_at  TIMESTAMPTZ,
    CONSTRAINT api_token_key_id_unique UNIQUE (key_id)
);


CREATE TABLE IF NOT EXISTS user_session (
    -- The hash is the key. The presented identifier is never stored, so there
    -- is nothing in this table to steal and replay.
    session_id_hash   TEXT        PRIMARY KEY,
    tenant_id         TEXT        NOT NULL,
    subject_id        TEXT        NOT NULL,
    role              TEXT        NOT NULL,
    kind              TEXT        NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    last_seen_at      TIMESTAMPTZ NOT NULL,
    device_id         TEXT,
    logon_session_id  TEXT,
    revoked_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS user_session_subject_idx ON user_session (tenant_id, subject_id);


CREATE TABLE IF NOT EXISTS submission (
    submission_id      TEXT        PRIMARY KEY,
    tenant_id          TEXT        NOT NULL,
    identity_id        TEXT        NOT NULL,
    device_id          TEXT,
    device_session_id  TEXT,
    trace_id           TEXT        NOT NULL,
    -- What the client *claimed* the trace was. Recorded, never adopted as the
    -- correlation id.
    client_trace_id    TEXT,
    -- The URL as submitted, with any userinfo redacted before storage.
    url_raw            TEXT        NOT NULL,
    url_canonical      TEXT        NOT NULL,
    url_sha256         TEXT        NOT NULL,
    source             TEXT        NOT NULL,
    status             TEXT        NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL,
    -- Set when this submission was answered from an earlier one instead of
    -- being detonated again. The row still exists: dedup suppresses the
    -- detonation, never the attribution record.
    dedup_of           TEXT,
    CONSTRAINT submission_source_known
        CHECK (source IN ('extension', 'agent', 'api', 'email_gw')),
    CONSTRAINT submission_status_known
        CHECK (status IN ('queued', 'deduplicated', 'running', 'complete', 'failed'))
);

CREATE INDEX IF NOT EXISTS submission_dedup_idx
    ON submission (tenant_id, url_sha256, created_at);
CREATE INDEX IF NOT EXISTS submission_identity_idx
    ON submission (tenant_id, identity_id, created_at);
CREATE INDEX IF NOT EXISTS submission_trace_idx ON submission (trace_id);


CREATE TABLE IF NOT EXISTS idempotency_key (
    tenant_id        TEXT        NOT NULL,
    -- Scoped to the caller as well as the tenant: a key namespace shared across
    -- identities would let one caller's key collide with — or deliberately
    -- shadow — another's.
    subject_id       TEXT        NOT NULL,
    idempotency_key  TEXT        NOT NULL,
    -- SHA-256 of the canonical request. A replay carrying the same key and a
    -- different body is a conflict, not a retry.
    request_sha256   TEXT        NOT NULL,
    submission_id    TEXT        NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, subject_id, idempotency_key)
);


CREATE TABLE IF NOT EXISTS allowlist_entry (
    entry_id    TEXT        PRIMARY KEY,
    tenant_id   TEXT        NOT NULL,
    entry_type  TEXT        NOT NULL,
    value       TEXT        NOT NULL,
    reason      TEXT        NOT NULL,
    created_by  TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);


CREATE TABLE IF NOT EXISTS allowlist_proposal (
    proposal_id  TEXT        PRIMARY KEY,
    tenant_id    TEXT        NOT NULL,
    entry_type   TEXT        NOT NULL,
    value        TEXT        NOT NULL,
    reason       TEXT        NOT NULL,
    proposed_by  TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    status       TEXT        NOT NULL
);


-- The application role. Created with LOGIN by 000_app_role.sh; this is only the
-- table-level authority it holds.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ilip_app') THEN
        CREATE ROLE ilip_app NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON device, enrollment_credential, device_session, api_token,
              user_session, submission, idempotency_key, allowlist_entry,
              allowlist_proposal
    FROM PUBLIC;

REVOKE ALL ON device, enrollment_credential, device_session, api_token,
              user_session, submission, idempotency_key, allowlist_entry,
              allowlist_proposal
    FROM ilip_app;

-- SELECT, INSERT and UPDATE. Deliberately no DELETE and no TRUNCATE: see the
-- header. If a future migration needs one, it needs a reason in writing first.
GRANT SELECT, INSERT, UPDATE ON
    device, enrollment_credential, device_session, api_token,
    user_session, submission, idempotency_key, allowlist_entry,
    allowlist_proposal
    TO ilip_app;

COMMIT;
