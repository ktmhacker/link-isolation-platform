"""Argon2id local authentication for analyst mode.

SPEC.md §8.1: enterprise mode has **no local passwords** — humans authenticate
through the IdP. Local accounts exist for analyst/demo deployments and are
"clearly marked non-enterprise". That marking is enforced here rather than
documented: :func:`assert_local_auth_permitted` refuses to run in a
production-like environment, so a demo shortcut cannot quietly become the
production login path.

Argon2id is the choice because it is memory-hard: unlike PBKDF2 or bcrypt, the
attacker's GPU advantage is bounded by RAM bandwidth rather than by core count.
The parameters below follow the OWASP baseline (19 MiB, t=2, p=1).

Verification always runs the KDF, even for a user that does not exist. Skipping
it on a missing account turns response latency into a user-enumeration oracle:
"this address is not registered" is exactly what an attacker wants to learn
before spending a credential-stuffing budget.
"""

from __future__ import annotations

from typing import Final

from argon2 import PasswordHasher
from argon2 import exceptions as argon2_exceptions
from argon2.profiles import RFC_9106_LOW_MEMORY

from ilip.core.config import Environment

__all__ = [
    "MIN_PASSWORD_LENGTH",
    "LocalAuthNotPermitted",
    "PasswordVerificationError",
    "assert_local_auth_permitted",
    "hash_password",
    "needs_rehash",
    "verify_password",
]

#: NIST SP 800-63B: length is the control that matters; composition rules are
#: not. Long minimum, no forced symbol classes.
MIN_PASSWORD_LENGTH: Final[int] = 12

#: Bounded so a multi-megabyte body cannot be turned into a CPU exhaustion
#: attack against the KDF on an unauthenticated endpoint.
MAX_PASSWORD_LENGTH: Final[int] = 1024

_HASHER: Final[PasswordHasher] = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)

#: A real Argon2id hash of a value nobody knows, used to spend the same CPU on a
#: missing account as on a real one. Computed once at import.
_DUMMY_HASH: Final[str] = _HASHER.hash("not-a-real-account-placeholder")


class LocalAuthNotPermitted(RuntimeError):
    """Local password auth was attempted in an environment that forbids it."""


class PasswordVerificationError(ValueError):
    """Authentication failed. One type for every cause, by design."""


def assert_local_auth_permitted(environment: Environment) -> None:
    """Refuse local password auth in staging or production (SPEC.md §8.1).

    Enforced in code rather than left to configuration discipline: analyst mode
    is a demo affordance, and the failure mode of "someone enabled it in prod"
    is a password database in a system whose threat model says there isn't one.
    """
    if environment.is_production_like:
        raise LocalAuthNotPermitted(
            f"local password authentication is not available in {environment.value}; "
            "enterprise deployments authenticate humans through OIDC (SPEC.md §8.1)"
        )


def hash_password(password: str) -> str:
    """Hash a password with Argon2id. Returns the full PHC string."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    return _HASHER.hash(password)


def verify_password(password: str, stored_hash: str | None) -> None:
    """Verify a password, in constant work whether or not the account exists.

    ``stored_hash=None`` means "no such user". The KDF still runs, against a
    dummy hash, and the failure is identical — so timing does not reveal which
    addresses are registered.

    Raises :class:`PasswordVerificationError` on any failure.
    """
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordVerificationError("authentication failed")

    target = stored_hash if stored_hash is not None else _DUMMY_HASH
    try:
        _HASHER.verify(target, password)
    except argon2_exceptions.VerificationError as exc:
        raise PasswordVerificationError("authentication failed") from exc
    except argon2_exceptions.InvalidHashError as exc:
        # A corrupt or truncated stored hash must fail closed, not throw a
        # different exception that a caller might handle as "not a password
        # problem" and let through.
        raise PasswordVerificationError("authentication failed") from exc

    if stored_hash is None:
        # The dummy verified, which only happens if someone submits the
        # placeholder. Still a failure: the account does not exist.
        raise PasswordVerificationError("authentication failed")


def needs_rehash(stored_hash: str) -> bool:
    """Whether a stored hash predates the current cost parameters.

    Raising Argon2 costs is only useful if existing hashes migrate; callers
    rehash on the next successful login, which is the one moment the plaintext
    is legitimately available.
    """
    try:
        return _HASHER.check_needs_rehash(stored_hash)
    except argon2_exceptions.InvalidHashError:
        return True
