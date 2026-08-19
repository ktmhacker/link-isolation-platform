"""Argon2id local authentication for analyst mode.

SPEC.md §8.1: local accounts exist for analyst/demo deployments only, and
enterprise mode has no local passwords at all. The tests treat that as a control
to enforce rather than a note in the docs — a demo shortcut that survives into
production is a password database in a system whose threat model says there
isn't one.
"""

from __future__ import annotations

import pytest

from ilip.core.config import Environment
from ilip.identity.passwords import (
    MIN_PASSWORD_LENGTH,
    LocalAuthNotPermitted,
    PasswordVerificationError,
    assert_local_auth_permitted,
    hash_password,
    needs_rehash,
    verify_password,
)

pytestmark = pytest.mark.security

GOOD_PASSWORD = "correct horse battery staple"  # pragma: allowlist secret - a fixture


class TestAnalystModeOnly:
    @pytest.mark.parametrize("environment", [Environment.dev, Environment.test])
    def test_permitted_in_non_production(self, environment: Environment) -> None:
        assert_local_auth_permitted(environment)

    @pytest.mark.parametrize("environment", [Environment.staging, Environment.production])
    def test_refused_in_production_like_environments(self, environment: Environment) -> None:
        with pytest.raises(LocalAuthNotPermitted, match="OIDC"):
            assert_local_auth_permitted(environment)


class TestHashing:
    def test_hash_is_argon2id(self) -> None:
        assert hash_password(GOOD_PASSWORD).startswith("$argon2id$")

    def test_hash_does_not_contain_the_password(self) -> None:
        assert GOOD_PASSWORD not in hash_password(GOOD_PASSWORD)

    def test_the_same_password_hashes_differently_each_time(self) -> None:
        """Per-hash salt: identical passwords must not produce identical rows,
        or the table itself reveals which accounts share a password."""
        assert hash_password(GOOD_PASSWORD) != hash_password(GOOD_PASSWORD)

    def test_short_passwords_are_refused(self) -> None:
        with pytest.raises(ValueError, match=str(MIN_PASSWORD_LENGTH)):
            hash_password("a" * (MIN_PASSWORD_LENGTH - 1))

    def test_absurdly_long_passwords_are_refused(self) -> None:
        """An unbounded password is a CPU-exhaustion vector against the KDF on
        an unauthenticated endpoint."""
        with pytest.raises(ValueError, match="at most"):
            hash_password("a" * 5000)


class TestVerification:
    def test_the_right_password_verifies(self) -> None:
        verify_password(GOOD_PASSWORD, hash_password(GOOD_PASSWORD))

    def test_the_wrong_password_is_refused(self) -> None:
        with pytest.raises(PasswordVerificationError):
            verify_password("not the password at all", hash_password(GOOD_PASSWORD))

    def test_a_missing_account_still_fails_closed(self) -> None:
        """`stored_hash=None` means no such user. It must never verify."""
        with pytest.raises(PasswordVerificationError):
            verify_password(GOOD_PASSWORD, None)

    def test_a_corrupt_stored_hash_fails_closed(self) -> None:
        """A truncated or garbage row must be an authentication failure, not a
        different exception a caller might treat as a non-password problem."""
        for corrupt in ("", "not-a-hash", "$argon2id$v=19$m=1", "$2b$12$abcdefg"):
            with pytest.raises(PasswordVerificationError):
                verify_password(GOOD_PASSWORD, corrupt)

    def test_failure_message_is_uniform(self) -> None:
        """Wrong password and unknown account must be indistinguishable."""
        messages = set()
        for password, stored in (
            ("wrong password here", hash_password(GOOD_PASSWORD)),
            (GOOD_PASSWORD, None),
            (GOOD_PASSWORD, "corrupt"),
        ):
            with pytest.raises(PasswordVerificationError) as caught:
                verify_password(password, stored)
            messages.add(str(caught.value))
        assert len(messages) == 1, f"distinguishable failures: {messages}"

    def test_verification_runs_the_kdf_even_for_a_missing_account(self) -> None:
        """Guards the user-enumeration oracle.

        Timing is too noisy to assert on directly in a unit test, so this asserts
        the structural property that makes the timing equal: the no-account path
        goes through the same verifier against a real Argon2id hash. If the
        implementation ever short-circuits on `None`, the dummy hash becomes
        unused and this fails.
        """
        from ilip.identity import passwords

        assert passwords._DUMMY_HASH.startswith("$argon2id$")
        calls: list[str] = []
        real = passwords._HASHER

        class SpyHasher:
            """`PasswordHasher.verify` is read-only, so stand in for the whole
            hasher rather than patching a method onto it."""

            def verify(self, stored: str, password: str) -> bool:
                calls.append(stored)
                return real.verify(stored, password)

        # `_HASHER` is Final for callers; the test replaces it deliberately
        # and restores it in `finally`.
        monkey = SpyHasher()
        passwords._HASHER = monkey  # type: ignore[assignment,misc]
        try:
            with pytest.raises(PasswordVerificationError):
                verify_password(GOOD_PASSWORD, None)
        finally:
            passwords._HASHER = real  # type: ignore[misc]

        assert calls == [passwords._DUMMY_HASH], (
            "the missing-account path skipped the KDF, which makes response "
            "latency a user-enumeration oracle"
        )


class TestRehashing:
    def test_a_current_hash_does_not_need_rehashing(self) -> None:
        assert needs_rehash(hash_password(GOOD_PASSWORD)) is False

    def test_a_weaker_hash_is_flagged(self) -> None:
        weak = "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHRzYWx0$" + "a" * 43
        assert needs_rehash(weak) is True

    def test_an_unparseable_hash_is_flagged_for_replacement(self) -> None:
        assert needs_rehash("nonsense") is True
