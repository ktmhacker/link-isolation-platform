"""Machine tokens — SR-ID-02, SR-ID-03, SR-ID-04, SR-ID-08.

A machine token is shown to a human exactly once, at creation, and is never
recoverable afterwards. What the database holds is a hash and a lookup prefix,
so a full dump of the tokens table grants an attacker nothing they can present.

The wire format is SPEC.md §8.1::

    ilip_<env>_<key_id>_<secret>
         ^^^^^  ^^^^^^^^  ^^^^^^^^
         scope  lookup    256 bits of entropy, hashed at rest

The ``key_id`` exists because the alternative is worse. Without it, verifying a
token means hashing the presented value against every stored row — so either the
hash is fast enough to make that loop cheap (and therefore fast enough to attack
offline), or it is slow and every request pays for a table scan. A random,
non-secret ``key_id`` turns verification into one indexed lookup plus one
comparison.

The ``env`` segment is load-bearing, not decorative. Environments share this code
and often share an operator's clipboard; a token minted against dev and pasted
into production must be refused *as a token*, not merely fail to match a row that
happens not to exist in that database. :func:`verify_token` therefore requires
the deployment's own environment and refuses any token that does not name it —
so a restored production snapshot in staging, which does bring the matching rows
with it, still cannot be authenticated against.

**Why SHA-256 and not Argon2id.** Password hashing is slow on purpose because
passwords are low-entropy and guessable. These tokens carry 256 bits from
:mod:`secrets`; there is no dictionary to try and no guess that will land inside
the heat death of the universe. A slow KDF here would buy nothing and would add
a denial-of-service surface on an unauthenticated code path. Passwords use
Argon2id — see :mod:`ilip.identity.passwords`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
from dataclasses import dataclass, replace
from typing import NamedTuple

from ilip.core.config import Environment
from ilip.identity.rbac import Permission, Role, narrow_scopes

__all__ = [
    "MAX_TOKEN_LIFETIME",
    "TOKEN_SCHEME",
    "InvalidToken",
    "MachineToken",
    "MintedToken",
    "ParsedToken",
    "hash_token_secret",
    "mint_machine_token",
    "parse_token",
    "verify_token",
]

TOKEN_SCHEME = "ilip"  # noqa: S105 - a wire-format marker, not a secret

#: SR-ID-03 makes expiry mandatory; this is the ceiling on how far out it may be
#: set. A credential that lives longer than the employment of the person who
#: created it is not really a credential, it is a back door with paperwork.
MAX_TOKEN_LIFETIME = dt.timedelta(days=365)

_KEY_ID_BYTES = 8
_SECRET_BYTES = 32


class InvalidToken(ValueError):
    """A presented token was malformed, unknown, expired, or revoked.

    Deliberately one exception for all four. Distinguishing them in a response
    tells an attacker whether a token ever existed and whether it once worked.
    """


@dataclass(frozen=True, slots=True)
class MachineToken:
    """The stored half of a machine token. Contains nothing usable as a credential."""

    token_id: str
    environment: Environment
    key_id: str
    secret_hash: str
    role: Role
    scopes: frozenset[Permission]
    subject_id: str
    issued_by: str
    issued_at: dt.datetime
    expires_at: dt.datetime
    revoked_at: dt.datetime | None = None
    ip_allowlist: tuple[str, ...] = ()

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def is_expired(self, *, now: dt.datetime) -> bool:
        return now >= self.expires_at

    def revoke(self, *, now: dt.datetime) -> MachineToken:
        """Revocation is a new value, not a mutation — these records are audit evidence."""
        if self.is_revoked:
            return self
        return replace(self, revoked_at=now)


@dataclass(frozen=True, slots=True)
class MintedToken:
    """The one and only time the plaintext exists (SR-ID-02)."""

    plaintext: str
    record: MachineToken

    def __repr__(self) -> str:
        # The plaintext must not reach a log, a traceback, or a test report.
        return f"MintedToken(record={self.record.token_id!r}, plaintext=<redacted>)"


def hash_token_secret(secret: str) -> str:
    """Hash the secret half for storage. See the module docstring on SHA-256."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def mint_machine_token(
    *,
    subject_id: str,
    issued_by: str,
    issuer_role: Role,
    scopes: frozenset[Permission],
    environment: Environment,
    expires_at: dt.datetime,
    now: dt.datetime,
    ip_allowlist: tuple[str, ...] = (),
    token_id: str | None = None,
) -> MintedToken:
    """Create a machine token, enforcing every issuance-time rule in one place.

    Raises :class:`ScopeError` for a scope set that is empty, forbidden to
    machine identities (SR-ID-04), or wider than the issuer holds (SR-ID-08);
    and :class:`ValueError` for a missing, past, or over-long expiry (SR-ID-03).
    """
    if expires_at.tzinfo is None or now.tzinfo is None:
        raise ValueError("token timestamps must be timezone-aware")
    if expires_at <= now:
        raise ValueError("machine token expiry must be in the future")
    if expires_at - now > MAX_TOKEN_LIFETIME:
        raise ValueError(
            f"machine token lifetime exceeds the {MAX_TOKEN_LIFETIME.days}-day maximum"
        )

    validated = narrow_scopes(scopes, issuer_role)

    key_id = secrets.token_hex(_KEY_ID_BYTES)
    secret = secrets.token_urlsafe(_SECRET_BYTES)
    plaintext = f"{TOKEN_SCHEME}_{environment.value}_{key_id}_{secret}"

    record = MachineToken(
        token_id=token_id or secrets.token_hex(16),
        environment=environment,
        key_id=key_id,
        secret_hash=hash_token_secret(secret),
        role=Role.integration,
        scopes=validated,
        subject_id=subject_id,
        issued_by=issued_by,
        issued_at=now,
        expires_at=expires_at,
        ip_allowlist=ip_allowlist,
    )
    return MintedToken(plaintext=plaintext, record=record)


class ParsedToken(NamedTuple):
    """The three public segments of a presented token. Carries no authority."""

    environment: Environment
    key_id: str
    secret: str


def parse_token(presented: str) -> ParsedToken:
    """Split a presented token into its segments without touching storage."""
    # Bounded split, because the secret half is base64url and legitimately
    # contains `_`. Splitting on every underscore rejected roughly half of all
    # valid tokens — nondeterministically, which is the worst way to find out.
    parts = presented.split("_", 3)
    if len(parts) != 4 or parts[0] != TOKEN_SCHEME or not all(parts[1:]):
        raise InvalidToken("malformed token")
    try:
        environment = Environment(parts[1])
    except ValueError as exc:
        # An unknown environment name is malformed, not merely unrecognised —
        # there is no deployment it could ever be valid for.
        raise InvalidToken("malformed token") from exc
    return ParsedToken(environment=environment, key_id=parts[2], secret=parts[3])


def verify_token(
    presented: str,
    record: MachineToken,
    *,
    environment: Environment,
    now: dt.datetime,
    client_ip: str | None = None,
) -> MachineToken:
    """Verify a presented token against its stored record.

    ``environment`` is the environment *this deployment is running as*, and is
    required rather than defaulted: the safe value differs per deployment, so
    there is no default that is not wrong somewhere.

    Revocation is checked here, on every request, rather than cached — SR-ID-03
    requires revocation to take effect on the *next* request, which a cache with
    any TTL at all cannot promise.
    """
    parsed = parse_token(presented)

    # Both halves of the environment check matter. The presented token must name
    # this deployment, and the row it is being checked against must belong to it
    # too — the second is what a restored cross-environment database backup
    # violates, and it brings its own matching rows along.
    if parsed.environment is not environment or record.environment is not environment:
        raise InvalidToken("token not recognised")

    # The key_id selected the row; confirming it belongs to this record keeps a
    # lookup bug from becoming an authentication bug.
    if not hmac.compare_digest(parsed.key_id, record.key_id):
        raise InvalidToken("token not recognised")

    expected = record.secret_hash
    actual = hash_token_secret(parsed.secret)
    # Constant-time even though both sides are hashes: the comparison result is
    # observable through response timing, and there is no reason to leak it.
    if not hmac.compare_digest(expected, actual):
        raise InvalidToken("token not recognised")

    if record.is_revoked:
        raise InvalidToken("token not recognised")
    if record.is_expired(now=now):
        raise InvalidToken("token not recognised")

    if record.ip_allowlist and (client_ip is None or client_ip not in record.ip_allowlist):
        raise InvalidToken("token not recognised")

    return record
