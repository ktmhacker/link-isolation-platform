"""Machine tokens — SR-ID-02, SR-ID-03, SR-ID-04, SR-ID-08.

The properties under test are the ones that survive a database compromise and a
disgruntled leaver: the stored row is not a credential, expiry is not optional,
and revocation is not eventually-consistent.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.identity.rbac import Permission, Role, ScopeError
from ilip.identity.tokens import (
    MAX_TOKEN_LIFETIME,
    InvalidToken,
    MintedToken,
    hash_token_secret,
    mint_machine_token,
    parse_token,
    verify_token,
)

pytestmark = pytest.mark.security

P = Permission
NOW = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.UTC)
VALID_SCOPES = frozenset({P.submission_create, P.verdict_read})


def mint(**overrides: object) -> MintedToken:
    kwargs: dict[str, object] = {
        "subject_id": "svc-ingest",
        "issued_by": "admin-1",
        "issuer_role": Role.admin,
        "scopes": VALID_SCOPES,
        "expires_at": NOW + dt.timedelta(days=30),
        "now": NOW,
    }
    kwargs.update(overrides)
    return mint_machine_token(**kwargs)  # type: ignore[arg-type]


class TestStoredFormIsNotACredential:
    """SR-ID-02: hashed at rest, never recoverable, shown once."""

    def test_plaintext_is_not_stored_on_the_record(self) -> None:
        minted = mint()
        stored = repr(minted.record) + str(
            vars(minted.record) if hasattr(minted.record, "__dict__") else ""
        )
        _, secret = parse_token(minted.plaintext)
        assert secret not in stored
        assert minted.plaintext not in stored

    def test_record_holds_a_hash_that_matches_the_secret(self) -> None:
        minted = mint()
        _, secret = parse_token(minted.plaintext)
        assert minted.record.secret_hash == hash_token_secret(secret)
        assert minted.record.secret_hash != secret

    def test_minted_token_repr_redacts_the_plaintext(self) -> None:
        """A MintedToken reaching a log or a pytest failure dump must not leak."""
        minted = mint()
        assert minted.plaintext not in repr(minted)
        assert "<redacted>" in repr(minted)

    def test_two_tokens_never_collide(self) -> None:
        seen = {mint().plaintext for _ in range(50)}
        assert len(seen) == 50

    def test_prefix_is_not_secret_but_is_unique_enough_to_index(self) -> None:
        prefixes = {mint().record.prefix for _ in range(50)}
        assert len(prefixes) == 50
        minted = mint()
        prefix, _ = parse_token(minted.plaintext)
        assert prefix == minted.record.prefix


class TestExpiryIsMandatory:
    """SR-ID-03: mandatory expiry, with a ceiling."""

    def test_expiry_in_the_past_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="future"):
            mint(expires_at=NOW - dt.timedelta(seconds=1))

    def test_expiry_equal_to_now_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="future"):
            mint(expires_at=NOW)

    def test_lifetime_beyond_the_ceiling_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="maximum"):
            mint(expires_at=NOW + MAX_TOKEN_LIFETIME + dt.timedelta(days=1))

    def test_naive_timestamps_are_rejected(self) -> None:
        """A naive datetime silently compared against an aware one is how an
        'expired' token stays valid for the length of a UTC offset."""
        with pytest.raises(ValueError, match="timezone-aware"):
            mint(expires_at=dt.datetime(2027, 1, 1))

    def test_an_expired_token_does_not_verify(self) -> None:
        minted = mint(expires_at=NOW + dt.timedelta(hours=1))
        later = NOW + dt.timedelta(hours=2)
        with pytest.raises(InvalidToken):
            verify_token(minted.plaintext, minted.record, now=later)


class TestRevocationIsImmediate:
    """SR-ID-03: revocation takes effect on the *next* request."""

    def test_revoked_token_is_refused(self) -> None:
        minted = mint()
        revoked = minted.record.revoke(now=NOW + dt.timedelta(minutes=1))
        with pytest.raises(InvalidToken):
            verify_token(minted.plaintext, revoked, now=NOW + dt.timedelta(minutes=2))

    def test_revocation_does_not_mutate_the_original_record(self) -> None:
        """Audit evidence is append-only; the pre-revocation row must survive."""
        minted = mint()
        revoked = minted.record.revoke(now=NOW)
        assert minted.record.revoked_at is None
        assert revoked.revoked_at == NOW

    def test_revoking_twice_is_idempotent(self) -> None:
        once = mint().record.revoke(now=NOW)
        twice = once.revoke(now=NOW + dt.timedelta(days=1))
        assert twice.revoked_at == NOW


class TestScopeRulesAtIssuance:
    """SR-ID-04 and SR-ID-08 at the point of minting."""

    @pytest.mark.parametrize(
        "forbidden",
        [P.ioc_approve, P.role_assign, P.token_issue, P.audit_read, P.config_change],
    )
    def test_approval_and_admin_scopes_are_refused(self, forbidden: Permission) -> None:
        with pytest.raises(ScopeError):
            mint(scopes=frozenset({P.submission_create, forbidden}))

    def test_empty_scopes_are_refused(self) -> None:
        with pytest.raises(ScopeError):
            mint(scopes=frozenset())

    def test_issued_token_always_carries_the_integration_role(self) -> None:
        """Whatever the issuer holds, the token authenticates as `integration`."""
        assert mint(issuer_role=Role.admin).record.role is Role.integration

    def test_scopes_are_stored_exactly_as_validated(self) -> None:
        assert mint().record.scopes == VALID_SCOPES


class TestVerification:
    def test_a_good_token_verifies(self) -> None:
        minted = mint()
        assert verify_token(minted.plaintext, minted.record, now=NOW) is minted.record

    def test_a_tampered_secret_is_refused(self) -> None:
        minted = mint()
        prefix, secret = parse_token(minted.plaintext)
        forged = f"ilip_{prefix}_{secret[:-1]}{'A' if secret[-1] != 'A' else 'B'}"
        with pytest.raises(InvalidToken):
            verify_token(forged, minted.record, now=NOW)

    @pytest.mark.parametrize(
        "malformed",
        ["", "ilip", "ilip_", "ilip_abc", "wrong_abc_def", "ilip__def", "ilip_abc_"],
    )
    def test_malformed_tokens_are_refused(self, malformed: str) -> None:
        with pytest.raises(InvalidToken):
            parse_token(malformed)

    def test_failure_modes_are_indistinguishable(self) -> None:
        """Expired, revoked and wrong-secret must all say the same thing.

        Distinguishing them tells an attacker whether a token ever existed and
        whether it once worked — which is exactly the oracle needed to decide
        whether a stolen credential is worth pursuing.
        """
        minted = mint(expires_at=NOW + dt.timedelta(hours=1))
        prefix, secret = parse_token(minted.plaintext)
        forged = f"ilip_{prefix}_{'x' * len(secret)}"

        messages = set()
        for token, record, when in (
            (forged, minted.record, NOW),
            (minted.plaintext, minted.record.revoke(now=NOW), NOW),
            (minted.plaintext, minted.record, NOW + dt.timedelta(days=2)),
        ):
            with pytest.raises(InvalidToken) as caught:
                verify_token(token, record, now=when)
            messages.add(str(caught.value))
        assert len(messages) == 1, f"failure modes are distinguishable: {messages}"


class TestIpAllowlist:
    def test_absent_allowlist_permits_any_source(self) -> None:
        minted = mint()
        assert verify_token(minted.plaintext, minted.record, now=NOW, client_ip="9.9.9.9")

    def test_allowlisted_ip_is_permitted(self) -> None:
        minted = mint(ip_allowlist=("10.0.0.5",))
        assert verify_token(minted.plaintext, minted.record, now=NOW, client_ip="10.0.0.5")

    def test_non_allowlisted_ip_is_refused(self) -> None:
        minted = mint(ip_allowlist=("10.0.0.5",))
        with pytest.raises(InvalidToken):
            verify_token(minted.plaintext, minted.record, now=NOW, client_ip="10.0.0.6")

    def test_missing_client_ip_against_an_allowlist_fails_closed(self) -> None:
        """An unknown source address must not satisfy an allowlist."""
        minted = mint(ip_allowlist=("10.0.0.5",))
        with pytest.raises(InvalidToken):
            verify_token(minted.plaintext, minted.record, now=NOW, client_ip=None)
