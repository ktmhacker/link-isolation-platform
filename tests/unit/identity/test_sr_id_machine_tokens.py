"""Machine tokens — SR-ID-02, SR-ID-03, SR-ID-04, SR-ID-08.

The properties under test are the ones that survive a database compromise and a
disgruntled leaver: the stored row is not a credential, expiry is not optional,
and revocation is not eventually-consistent.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.core.config import Environment
from ilip.identity.rbac import Permission, Role, ScopeError
from ilip.identity.tokens import (
    MAX_TOKEN_LIFETIME,
    TOKEN_SCHEME,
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
ENV = Environment.production
VALID_SCOPES = frozenset({P.submission_create, P.verdict_read})


def mint(**overrides: object) -> MintedToken:
    kwargs: dict[str, object] = {
        "subject_id": "svc-ingest",
        "issued_by": "admin-1",
        "issuer_role": Role.admin,
        "scopes": VALID_SCOPES,
        "environment": ENV,
        "expires_at": NOW + dt.timedelta(days=30),
        "now": NOW,
    }
    kwargs.update(overrides)
    return mint_machine_token(**kwargs)  # type: ignore[arg-type]


def check(presented: str, record: object, **overrides: object) -> object:
    """verify_token with this suite's defaults filled in."""
    kwargs: dict[str, object] = {"environment": ENV, "now": NOW}
    kwargs.update(overrides)
    return verify_token(presented, record, **kwargs)  # type: ignore[arg-type]


class TestStoredFormIsNotACredential:
    """SR-ID-02: hashed at rest, never recoverable, shown once."""

    def test_plaintext_is_not_stored_on_the_record(self) -> None:
        minted = mint()
        stored = repr(minted.record) + str(
            vars(minted.record) if hasattr(minted.record, "__dict__") else ""
        )
        secret = parse_token(minted.plaintext).secret
        assert secret not in stored
        assert minted.plaintext not in stored

    def test_record_holds_a_hash_that_matches_the_secret(self) -> None:
        minted = mint()
        secret = parse_token(minted.plaintext).secret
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

    def test_key_id_is_not_secret_but_is_unique_enough_to_index(self) -> None:
        key_ids = {mint().record.key_id for _ in range(50)}
        assert len(key_ids) == 50
        minted = mint()
        assert parse_token(minted.plaintext).key_id == minted.record.key_id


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
            check(minted.plaintext, minted.record, now=later)


class TestRevocationIsImmediate:
    """SR-ID-03: revocation takes effect on the *next* request."""

    def test_revoked_token_is_refused(self) -> None:
        minted = mint()
        revoked = minted.record.revoke(now=NOW + dt.timedelta(minutes=1))
        with pytest.raises(InvalidToken):
            check(minted.plaintext, revoked, now=NOW + dt.timedelta(minutes=2))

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


class TestWireFormat:
    """SPEC.md §8.1: `ilip_<env>_<key_id>_<secret>`, four segments."""

    def test_plaintext_has_the_four_spec_segments(self) -> None:
        minted = mint()
        head, env, key_id, secret = minted.plaintext.split("_", 3)
        assert head == TOKEN_SCHEME
        assert env == ENV.value
        assert key_id == minted.record.key_id
        assert secret

    def test_the_environment_segment_names_the_minting_environment(self) -> None:
        for environment in Environment:
            minted = mint(environment=environment)
            assert minted.plaintext.startswith(f"{TOKEN_SCHEME}_{environment.value}_")
            assert parse_token(minted.plaintext).environment is environment
            assert minted.record.environment is environment

    def test_a_secret_containing_underscores_survives_the_round_trip(self) -> None:
        """The secret is base64url and legitimately contains `_`; only the first
        three separators are structural."""
        minted = mint()
        parsed = parse_token(minted.plaintext)
        assert parsed.secret == minted.plaintext.split("_", 3)[3]
        assert minted.record.secret_hash == hash_token_secret(parsed.secret)


class TestVerification:
    def test_a_good_token_verifies(self) -> None:
        minted = mint()
        assert check(minted.plaintext, minted.record) is minted.record

    def test_a_tampered_secret_is_refused(self) -> None:
        minted = mint()
        parsed = parse_token(minted.plaintext)
        flipped = "A" if parsed.secret[-1] != "A" else "B"
        forged = f"{TOKEN_SCHEME}_{ENV.value}_{parsed.key_id}_{parsed.secret[:-1]}{flipped}"
        with pytest.raises(InvalidToken):
            check(forged, minted.record)

    def test_a_tampered_key_id_is_refused(self) -> None:
        """The key_id selects the row; it must also be verified against it."""
        minted = mint()
        parsed = parse_token(minted.plaintext)
        forged = f"{TOKEN_SCHEME}_{ENV.value}_{'0' * len(parsed.key_id)}_{parsed.secret}"
        with pytest.raises(InvalidToken):
            check(forged, minted.record)

    @pytest.mark.parametrize(
        "malformed",
        [
            "",
            "ilip",
            "ilip_",
            "ilip_production",
            "ilip_production_abc",
            "wrong_production_abc_def",
            "ilip__abc_def",
            "ilip_production__def",
            "ilip_production_abc_",
            # Three-segment tokens are the pre-§8.1 format; they must not be
            # accepted for compatibility, or the environment binding is optional.
            "ilip_abc_def",
            # An environment that does not exist is not merely unrecognised.
            "ilip_prod_abc_def",
            "ilip_PRODUCTION_abc_def",
        ],
    )
    def test_malformed_tokens_are_refused(self, malformed: str) -> None:
        with pytest.raises(InvalidToken):
            parse_token(malformed)


class TestEnvironmentBinding:
    """The `env` segment is a control, not a label."""

    def test_a_token_from_another_environment_is_refused(self) -> None:
        """A dev token pasted into production must not authenticate."""
        minted = mint(environment=Environment.dev)
        with pytest.raises(InvalidToken):
            check(minted.plaintext, minted.record, environment=Environment.production)

    @pytest.mark.parametrize("deployment", list(Environment))
    def test_every_environment_rejects_every_other(self, deployment: Environment) -> None:
        for minting in Environment:
            minted = mint(environment=minting)
            if minting is deployment:
                assert check(minted.plaintext, minted.record, environment=deployment)
            else:
                with pytest.raises(InvalidToken):
                    check(minted.plaintext, minted.record, environment=deployment)

    def test_a_restored_cross_environment_backup_does_not_authenticate(self) -> None:
        """The record and the token agree with each other but not with the
        deployment — which is exactly what a production snapshot restored into
        staging looks like. Checking only token-against-record would pass it."""
        minted = mint(environment=Environment.production)
        with pytest.raises(InvalidToken):
            check(minted.plaintext, minted.record, environment=Environment.staging)

    def test_relabelling_the_token_does_not_help(self) -> None:
        """Rewriting the env segment to name the target deployment fails on the
        record, and rewriting it is not possible without the secret anyway."""
        minted = mint(environment=Environment.dev)
        parsed = parse_token(minted.plaintext)
        relabelled = (
            f"{TOKEN_SCHEME}_{Environment.production.value}_{parsed.key_id}_{parsed.secret}"
        )
        with pytest.raises(InvalidToken):
            check(relabelled, minted.record, environment=Environment.production)

    def test_failure_modes_are_indistinguishable(self) -> None:
        """Expired, revoked and wrong-secret must all say the same thing.

        Distinguishing them tells an attacker whether a token ever existed and
        whether it once worked — which is exactly the oracle needed to decide
        whether a stolen credential is worth pursuing.
        """
        minted = mint(expires_at=NOW + dt.timedelta(hours=1))
        parsed = parse_token(minted.plaintext)
        forged = f"{TOKEN_SCHEME}_{ENV.value}_{parsed.key_id}_{'x' * len(parsed.secret)}"
        wrong_env = mint(environment=Environment.dev)

        messages = set()
        for token, record, when, env in (
            (forged, minted.record, NOW, ENV),
            (minted.plaintext, minted.record.revoke(now=NOW), NOW, ENV),
            (minted.plaintext, minted.record, NOW + dt.timedelta(days=2), ENV),
            # An environment mismatch joins the set: telling a caller that their
            # token is valid *somewhere else* confirms the credential is live.
            (wrong_env.plaintext, wrong_env.record, NOW, ENV),
        ):
            with pytest.raises(InvalidToken) as caught:
                verify_token(token, record, environment=env, now=when)
            messages.add(str(caught.value))
        assert len(messages) == 1, f"failure modes are distinguishable: {messages}"


class TestIpAllowlist:
    def test_absent_allowlist_permits_any_source(self) -> None:
        minted = mint()
        assert check(minted.plaintext, minted.record, client_ip="9.9.9.9")

    def test_allowlisted_ip_is_permitted(self) -> None:
        minted = mint(ip_allowlist=("10.0.0.5",))
        assert check(minted.plaintext, minted.record, client_ip="10.0.0.5")

    def test_non_allowlisted_ip_is_refused(self) -> None:
        minted = mint(ip_allowlist=("10.0.0.5",))
        with pytest.raises(InvalidToken):
            check(minted.plaintext, minted.record, client_ip="10.0.0.6")

    def test_missing_client_ip_against_an_allowlist_fails_closed(self) -> None:
        """An unknown source address must not satisfy an allowlist."""
        minted = mint(ip_allowlist=("10.0.0.5",))
        with pytest.raises(InvalidToken):
            check(minted.plaintext, minted.record, client_ip=None)
