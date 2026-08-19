"""The schema, declared once, in SQLAlchemy Core.

Two consumers, one definition. ``deploy/sql/`` is what an operator applies to
Postgres (as the schema owner, with the grants that make SR-AUD-03 real); this
module is what the application binds against and what the unit suite builds on
SQLite. They are checked against each other by
``tests/unit/db/test_schema_matches_migrations.py`` rather than trusted to stay
aligned — a schema that drifts from its migration fails in production and passes
every test, which is the worst available arrangement.

**Core, not the ORM.** The declarative ORM would give us objects; what this
system needs is the opposite — every statement visible, every predicate
explicit, and no lazy load that quietly issues a query without the tenant filter
on it. SR-API-02 (no string-built SQL) and SR-API-03 (isolation enforced in a
*single* layer) are both easier to prove when the statements are values built by
:mod:`ilip.db.repositories` and nothing else constructs one.

**Every tenant-scoped table carries ``tenant_id`` directly**, including
``device_session``, which SPEC.md §10 scopes through its device. Reaching
tenancy through a join makes isolation conditional on someone remembering to
write the join correctly every time; a column makes the filter uniform, and
uniform is what can be tested exhaustively.
"""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    Index,
    MetaData,
    PrimaryKeyConstraint,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB

__all__ = [
    "TENANT_SCOPED_TABLES",
    "allowlist_entry",
    "allowlist_proposal",
    "api_token",
    "audit_event",
    "device",
    "device_session",
    "enrollment_credential",
    "idempotency_key",
    "metadata",
    "submission",
    "user_session",
]

#: JSONB where it exists, JSON where it does not. The `metadata` column on
#: `audit_event` is JSONB in `deploy/sql/001_audit_append_only.sql`, and the two
#: definitions have to agree.
_JSON = JSON().with_variant(JSONB(), "postgresql")

#: Timezone-aware everywhere. SQLite has no timezone type and hands back naive
#: values regardless; `ilip.db.repositories._utc` reattaches UTC on read, so the
#: rest of the codebase never sees a naive datetime.
_TS = DateTime(timezone=True)

metadata = MetaData()


device = Table(
    "device",
    metadata,
    Column("device_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    # The three durable identifiers, in resolution order. Nullable because an
    # endpoint reports what it can see: a Linux host has no machine SID, a VM
    # may report a duplicated hardware UUID.
    Column("enrollment_id", Text),
    Column("machine_sid", Text),
    Column("hardware_uuid", Text),
    Column("serial", Text),
    Column("asset_tag", Text),
    # Display only. Deliberately not indexed: an index here is an invitation to
    # look a device up by name, which is the mistake SR-ATTR-02 exists to stop.
    Column("hostname", Text),
    Column("os_build", Text),
    Column("pubkey_fingerprint", Text, nullable=False),
    Column("enrolled_at", _TS, nullable=False),
    Column("status", Text, nullable=False),
    Column("retired_at", _TS),
    CheckConstraint(
        "status IN ('enrolled', 'suspended', 'retired')", name="device_status_known"
    ),
    # A fingerprint identifies exactly one device or the client-certificate
    # authentication in M4 has nothing to stand on.
    UniqueConstraint("pubkey_fingerprint", name="device_fingerprint_unique"),
    Index("device_tenant_enrollment_idx", "tenant_id", "enrollment_id"),
    Index("device_tenant_sid_idx", "tenant_id", "machine_sid"),
    Index("device_tenant_uuid_idx", "tenant_id", "hardware_uuid"),
)


enrollment_credential = Table(
    "enrollment_credential",
    metadata,
    Column("credential_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    Column("kind", Text, nullable=False),
    Column("issued_by", Text, nullable=False),
    Column("issued_at", _TS, nullable=False),
    Column("expires_at", _TS, nullable=False),
    Column("consumed_at", _TS),
    # A hash. The grant itself exists exactly once, in the hand of the person
    # who was given it.
    Column("secret_hash", Text, nullable=False),
    CheckConstraint("kind IN ('admin_issued', 'mdm_derived')", name="enrollment_kind_known"),
)


device_session = Table(
    "device_session",
    metadata,
    Column("session_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    Column("device_id", Text, nullable=False),
    Column("identity_id", Text, nullable=False),
    Column("logon_session_id", Text, nullable=False),
    Column("logon_type", Text, nullable=False),
    Column("started_at", _TS, nullable=False),
    # NULL means "still open". Never rewritten once set: the interval is the
    # answer to a question about the past (SR-ATTR-03).
    Column("ended_at", _TS),
    Index("device_session_device_started_idx", "tenant_id", "device_id", "started_at"),
    Index("device_session_identity_idx", "tenant_id", "identity_id", "started_at"),
)


api_token = Table(
    "api_token",
    metadata,
    Column("token_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    Column("environment", Text, nullable=False),
    # The lookup half. Non-secret by construction — see ilip.identity.tokens.
    Column("key_id", Text, nullable=False),
    Column("secret_hash", Text, nullable=False),
    Column("role", Text, nullable=False),
    Column("scopes", _JSON, nullable=False),
    Column("subject_id", Text, nullable=False),
    Column("issued_by", Text, nullable=False),
    Column("issued_at", _TS, nullable=False),
    # SR-ID-03: NOT NULL. A token with no expiry should be unrepresentable, not
    # merely discouraged.
    Column("expires_at", _TS, nullable=False),
    Column("revoked_at", _TS),
    Column("ip_allowlist", _JSON, nullable=False),
    Column("last_used_at", _TS),
    UniqueConstraint("key_id", name="api_token_key_id_unique"),
)


user_session = Table(
    "user_session",
    metadata,
    # The hash is the key. The presented identifier is never stored, so there is
    # nothing in this table to steal and replay.
    Column("session_id_hash", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    Column("subject_id", Text, nullable=False),
    Column("role", Text, nullable=False),
    Column("kind", Text, nullable=False),
    Column("created_at", _TS, nullable=False),
    Column("last_seen_at", _TS, nullable=False),
    Column("device_id", Text),
    Column("logon_session_id", Text),
    Column("revoked_at", _TS),
    Index("user_session_subject_idx", "tenant_id", "subject_id"),
)


submission = Table(
    "submission",
    metadata,
    Column("submission_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    # Attribution is NOT NULL on every axis a submission can have one. A
    # submission that cannot say who made it is the gap SR-ATTR-01 closes.
    Column("identity_id", Text, nullable=False),
    Column("device_id", Text),
    Column("device_session_id", Text),
    Column("trace_id", Text, nullable=False),
    # What the client *claimed* the trace was. Recorded, never adopted as the
    # correlation id — see ilip.api.routes.submissions on why.
    Column("client_trace_id", Text),
    # The raw URL as submitted, with any userinfo redacted before storage.
    Column("url_raw", Text, nullable=False),
    Column("url_canonical", Text, nullable=False),
    Column("url_sha256", Text, nullable=False),
    Column("source", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("created_at", _TS, nullable=False),
    # Set when this submission was answered from an earlier one instead of
    # being detonated again. The row still exists: dedup suppresses the
    # detonation, never the attribution record.
    Column("dedup_of", Text),
    CheckConstraint(
        "source IN ('extension', 'agent', 'api', 'email_gw')", name="submission_source_known"
    ),
    CheckConstraint(
        "status IN ('queued', 'deduplicated', 'running', 'complete', 'failed')",
        name="submission_status_known",
    ),
    # The dedup lookup: this tenant's recent submissions of this exact URL.
    Index("submission_dedup_idx", "tenant_id", "url_sha256", "created_at"),
    Index("submission_identity_idx", "tenant_id", "identity_id", "created_at"),
    Index("submission_trace_idx", "trace_id"),
)


idempotency_key = Table(
    "idempotency_key",
    metadata,
    Column("tenant_id", Text, primary_key=True),
    # Scoped to the caller as well as the tenant. A key namespace shared across
    # identities would let one caller's key collide with — or deliberately
    # shadow — another's.
    Column("subject_id", Text, primary_key=True),
    Column("idempotency_key", Text, primary_key=True),
    # SHA-256 of the canonical request. A replay carrying the same key and a
    # different body is a conflict, not a retry.
    Column("request_sha256", Text, nullable=False),
    Column("submission_id", Text, nullable=False),
    Column("created_at", _TS, nullable=False),
    Column("expires_at", _TS, nullable=False),
)


allowlist_entry = Table(
    "allowlist_entry",
    metadata,
    Column("entry_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    Column("entry_type", Text, nullable=False),
    Column("value", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("created_by", Text, nullable=False),
    Column("created_at", _TS, nullable=False),
)


allowlist_proposal = Table(
    "allowlist_proposal",
    metadata,
    Column("proposal_id", Text, primary_key=True),
    Column("tenant_id", Text, nullable=False),
    Column("entry_type", Text, nullable=False),
    Column("value", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("proposed_by", Text, nullable=False),
    Column("created_at", _TS, nullable=False),
    Column("status", Text, nullable=False),
)


#: Mirrors ``deploy/sql/001_audit_append_only.sql``. The migration is the
#: authority for Postgres — it carries the trigger and the grants, which have no
#: SQLAlchemy equivalent — and this is the binding the application writes
#: through.
audit_event = Table(
    "audit_event",
    metadata,
    # (tenant_id, seq), not seq alone: the chain is per tenant and each starts
    # at sequence 0, so a global sequence collides the moment a second tenant
    # writes its first entry.
    Column("seq", BigInteger, nullable=False, autoincrement=False),
    Column("tenant_id", Text, nullable=False),
    Column("actor_type", Text, nullable=False),
    Column("actor_id", Text, nullable=False),
    Column("action", Text, nullable=False),
    Column("outcome", Text, nullable=False),
    Column("target_type", Text, nullable=False),
    Column("target_id", Text, nullable=False),
    Column("trace_id", Text, nullable=False),
    Column("device_id", Text),
    Column("logon_session_id", Text),
    Column("at", _TS, nullable=False),
    Column("metadata", _JSON, nullable=False, default=dict),
    Column("prev_hash", Text, nullable=False),
    Column("entry_hash", Text, nullable=False),
    CheckConstraint(
        "actor_type IN ('user', 'machine', 'system')", name="audit_event_actor_type_known"
    ),
    CheckConstraint("outcome IN ('success', 'failure')", name="audit_event_outcome_known"),
    PrimaryKeyConstraint("tenant_id", "seq", name="audit_event_pkey"),
    UniqueConstraint("entry_hash", name="audit_event_entry_hash_unique"),
    Index("audit_event_actor_at_idx", "tenant_id", "actor_id", "at"),
    Index("audit_event_device_at_idx", "tenant_id", "device_id", "at"),
    Index("audit_event_trace_idx", "trace_id"),
)


#: Rate-limit and concurrency state lives in Redis, not here: it is per-second
#: churn with a TTL, and putting it in Postgres would put the intake path's hot
#: write on the same disk as the audit log.
TENANT_SCOPED_TABLES: tuple[Table, ...] = tuple(
    table for table in metadata.sorted_tables if "tenant_id" in table.c
)
