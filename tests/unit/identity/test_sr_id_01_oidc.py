"""OIDC Authorization Code + PKCE and ID-token validation — SR-ID-01.

Verification method from the requirements table: *token-validation test suite
including tampered/expired/wrong-audience tokens.*

Tokens here are signed with a real RSA keypair generated per test session, so
the signature check is genuinely exercised rather than stubbed. A second,
unrelated keypair stands in for "signed by something that is not our IdP" — the
case that a signature check alone catches and an `iss` check alone does not.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKSet
from jwt.utils import base64url_encode

from ilip.identity.oidc import (
    ALLOWED_ID_TOKEN_ALGORITHMS,
    OidcError,
    PkceError,
    build_authorization_url,
    generate_pkce_pair,
    resolve_signing_key,
    validate_id_token,
    verify_pkce,
)

pytestmark = pytest.mark.security

ISSUER = "https://idp.example.com"
AUDIENCE = "ilip-web"
NONCE = "nonce-abc123"
NOW = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.UTC)

REAL_KID = "idp-key-1"
ROTATED_KID = "idp-key-2"
FOREIGN_KID = "other-idp-key"


def _make_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def keys() -> dict[str, rsa.RSAPrivateKey]:
    return {kid: _make_key() for kid in (REAL_KID, ROTATED_KID, FOREIGN_KID)}


def _public_jwk(private: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    numbers = private.public_key().public_numbers()

    def b64(value: int) -> str:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64url_encode(raw).decode("ascii")

    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": b64(numbers.n),
        "e": b64(numbers.e),
    }


@pytest.fixture
def jwks(keys: dict[str, rsa.RSAPrivateKey]) -> PyJWKSet:
    """Only the IdP's own keys are published — the foreign key is not."""
    return PyJWKSet.from_dict(
        {"keys": [_public_jwk(keys[k], k) for k in (REAL_KID, ROTATED_KID)]}
    )


def make_token(
    keys: dict[str, rsa.RSAPrivateKey],
    *,
    kid: str = REAL_KID,
    issuer: str = ISSUER,
    audience: str | list[str] = AUDIENCE,
    nonce: str | None = NONCE,
    subject: str = "user-42",
    issued_at: dt.datetime = NOW,
    expires_at: dt.datetime | None = None,
    algorithm: str = "RS256",
    extra: dict[str, Any] | None = None,
) -> str:
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": int(issued_at.timestamp()),
        "exp": int((expires_at or issued_at + dt.timedelta(minutes=10)).timestamp()),
    }
    if nonce is not None:
        claims["nonce"] = nonce
    if extra:
        claims.update(extra)
    return jwt.encode(claims, keys[kid], algorithm=algorithm, headers={"kid": kid})


def validate(token: str, jwks: PyJWKSet, **overrides: Any) -> Any:
    kwargs: dict[str, Any] = {
        "jwks": jwks,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "nonce": NONCE,
        "now": NOW,
    }
    kwargs.update(overrides)
    return validate_id_token(token, **kwargs)


class TestPkce:
    """The proof that the client redeeming the code requested it."""

    def test_challenge_is_the_s256_of_the_verifier(self) -> None:
        pair = generate_pkce_pair()
        verify_pkce(pair.verifier, pair.challenge)

    def test_method_is_always_s256(self) -> None:
        """`plain` provides nothing when the authorization request is what is
        intercepted — the challenge would be the verifier."""
        assert generate_pkce_pair().method == "S256"

    def test_verifier_is_not_in_the_repr(self) -> None:
        pair = generate_pkce_pair()
        assert pair.verifier not in repr(pair)
        assert "<redacted>" in repr(pair)

    def test_pairs_are_unique(self) -> None:
        assert len({generate_pkce_pair().verifier for _ in range(50)}) == 50

    def test_a_wrong_verifier_is_refused(self) -> None:
        pair = generate_pkce_pair()
        other = generate_pkce_pair()
        with pytest.raises(PkceError):
            verify_pkce(other.verifier, pair.challenge)

    @pytest.mark.parametrize("length", [0, 1, 42, 129, 500])
    def test_verifiers_of_invalid_length_are_refused(self, length: int) -> None:
        """A short verifier is a guessable one; length is checked, not assumed."""
        with pytest.raises(PkceError, match="length"):
            verify_pkce("a" * length, generate_pkce_pair().challenge)

    def test_authorization_url_carries_the_challenge_not_the_verifier(self) -> None:
        url, request = build_authorization_url(
            authorization_endpoint=f"{ISSUER}/authorize",
            client_id=AUDIENCE,
            redirect_uri="https://ilip.example.com/cb",
            now=NOW,
        )
        assert request.pkce.challenge in url
        assert request.pkce.verifier not in url
        assert "code_challenge_method=S256" in url
        assert "response_type=code" in url

    def test_state_and_nonce_are_distinct_and_unguessable(self) -> None:
        _, a = build_authorization_url(
            authorization_endpoint=f"{ISSUER}/authorize",
            client_id=AUDIENCE,
            redirect_uri="https://ilip.example.com/cb",
            now=NOW,
        )
        _, b = build_authorization_url(
            authorization_endpoint=f"{ISSUER}/authorize",
            client_id=AUDIENCE,
            redirect_uri="https://ilip.example.com/cb",
            now=NOW,
        )
        assert a.state != a.nonce, "state and nonce defend different things"
        assert {a.state, a.nonce}.isdisjoint({b.state, b.nonce})
        assert len(a.state) >= 32


class TestAValidTokenIsAccepted:
    def test_happy_path(self, keys: Any, jwks: PyJWKSet) -> None:
        claims = validate(make_token(keys), jwks)
        assert claims.subject == "user-42"
        assert claims.issuer == ISSUER
        assert claims.nonce == NONCE

    def test_optional_email_is_carried_through(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, extra={"email": "a@example.com"})
        assert validate(token, jwks).email == "a@example.com"

    def test_audience_list_containing_us_is_accepted(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, audience=[AUDIENCE, "some-other-rp"])
        assert validate(token, jwks).subject == "user-42"


class TestSignature:
    """The check that stops anyone minting their own tokens."""

    def test_a_tampered_payload_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        """Flip a claim in the payload, keep the original signature."""
        header, payload, signature = make_token(keys).split(".")
        decoded = json.loads(
            jwt.utils.base64url_decode(payload.encode("ascii")).decode("utf-8")
        )
        decoded["sub"] = "admin-1"
        forged_payload = base64url_encode(json.dumps(decoded).encode("utf-8")).decode("ascii")
        with pytest.raises(OidcError):
            validate(f"{header}.{forged_payload}.{signature}", jwks)

    def test_a_tampered_signature_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys)
        head, _, sig = token.rpartition(".")
        flipped = "A" if sig[0] != "A" else "B"
        with pytest.raises(OidcError):
            validate(f"{head}.{flipped}{sig[1:]}", jwks)

    def test_a_token_signed_by_an_unpublished_key_is_rejected(
        self, keys: Any, jwks: PyJWKSet
    ) -> None:
        """Correct issuer and audience, signed by a key the IdP never published.

        This is the case an `iss` check alone cannot catch: the claims are
        entirely correct and only the key is wrong.
        """
        with pytest.raises(OidcError, match="kid"):
            validate(make_token(keys, kid=FOREIGN_KID), jwks)

    def test_key_rotation_is_supported(self, keys: Any, jwks: PyJWKSet) -> None:
        """A token signed with the newly published key validates without any
        change to configuration — sessions survive a rotation mid-flight."""
        assert validate(make_token(keys, kid=ROTATED_KID), jwks).subject == "user-42"

    def test_a_token_without_kid_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = jwt.encode(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "u",
                "nonce": NONCE,
                "iat": int(NOW.timestamp()),
                "exp": int((NOW + dt.timedelta(minutes=5)).timestamp()),
            },
            keys[REAL_KID],
            algorithm="RS256",
        )
        with pytest.raises(OidcError, match="kid"):
            validate(token, jwks)


class TestAlgorithmConfusion:
    """The family of bugs that broke a generation of JWT libraries."""

    def test_alg_none_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        unsigned = jwt.encode(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "admin-1",
                "nonce": NONCE,
                "iat": int(NOW.timestamp()),
                "exp": int((NOW + dt.timedelta(minutes=5)).timestamp()),
            },
            key="",
            algorithm="none",
            headers={"kid": REAL_KID},
        )
        with pytest.raises(OidcError, match="not permitted"):
            validate(unsigned, jwks)

    def test_hmac_signed_token_is_rejected_before_verification(
        self, keys: Any, jwks: PyJWKSet
    ) -> None:
        """The classic attack: sign with HS256 using the RSA *public* key as the
        HMAC secret, hoping the verifier treats "the key" as symmetric.

        Rejected on the algorithm allowlist, before any key is selected — so it
        never reaches a routine that could be confused.
        """
        forged = jwt.encode(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "admin-1",
                "nonce": NONCE,
                "iat": int(NOW.timestamp()),
                "exp": int((NOW + dt.timedelta(minutes=5)).timestamp()),
            },
            # 32+ bytes only to keep PyJWT from warning about key length; the
            # value is irrelevant, since the token must be refused on `alg`.
            key="any-shared-value-long-enough-for-hs256-rfc7518",
            algorithm="HS256",
            headers={"kid": REAL_KID},
        )
        with pytest.raises(OidcError, match="not permitted"):
            validate(forged, jwks)

    def test_only_asymmetric_algorithms_are_allowed(self) -> None:
        assert all(a.startswith(("RS", "ES", "PS")) for a in ALLOWED_ID_TOKEN_ALGORITHMS)
        assert "none" not in ALLOWED_ID_TOKEN_ALGORITHMS

    def test_garbage_is_rejected_without_crashing(self, jwks: PyJWKSet) -> None:
        for junk in ("", "not.a.token", "a.b", "...", "eyJhbGciOiJub25lIn0"):
            with pytest.raises(OidcError):
                resolve_signing_key(junk, jwks)


class TestExpiry:
    def test_an_expired_token_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(
            keys,
            issued_at=NOW - dt.timedelta(hours=2),
            expires_at=NOW - dt.timedelta(hours=1),
        )
        with pytest.raises(OidcError):
            validate(token, jwks)

    def test_expiry_just_inside_the_leeway_is_accepted(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, expires_at=NOW - dt.timedelta(seconds=5))
        assert validate(token, jwks).subject == "user-42"

    def test_expiry_beyond_the_leeway_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, expires_at=NOW - dt.timedelta(minutes=5))
        with pytest.raises(OidcError):
            validate(token, jwks)

    def test_a_token_missing_exp_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = jwt.encode(
            {
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "u",
                "nonce": NONCE,
                "iat": int(NOW.timestamp()),
            },
            keys[REAL_KID],
            algorithm="RS256",
            headers={"kid": REAL_KID},
        )
        with pytest.raises(OidcError):
            validate(token, jwks)


class TestAudience:
    """The confused-deputy case: correctly signed, for somebody else."""

    def test_a_token_for_another_relying_party_is_rejected(
        self, keys: Any, jwks: PyJWKSet
    ) -> None:
        token = make_token(keys, audience="some-other-app")
        with pytest.raises(OidcError):
            validate(token, jwks)

    def test_an_audience_list_without_us_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, audience=["app-a", "app-b"])
        with pytest.raises(OidcError):
            validate(token, jwks)

    def test_a_token_missing_aud_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = jwt.encode(
            {
                "iss": ISSUER,
                "sub": "u",
                "nonce": NONCE,
                "iat": int(NOW.timestamp()),
                "exp": int((NOW + dt.timedelta(minutes=5)).timestamp()),
            },
            keys[REAL_KID],
            algorithm="RS256",
            headers={"kid": REAL_KID},
        )
        with pytest.raises(OidcError):
            validate(token, jwks)


class TestIssuer:
    def test_a_token_from_another_issuer_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, issuer="https://evil.example.com")
        with pytest.raises(OidcError):
            validate(token, jwks)

    def test_issuer_is_compared_exactly(self, keys: Any, jwks: PyJWKSet) -> None:
        """A prefix or suffix match would accept https://idp.example.com.evil.net."""
        for near_miss in (
            f"{ISSUER}/",
            f"{ISSUER}.evil.net",
            ISSUER.replace("https", "http"),
            ISSUER.upper(),
        ):
            with pytest.raises(OidcError):
                validate(make_token(keys, issuer=near_miss), jwks)


class TestNonce:
    """Binds the token to *this* login attempt."""

    def test_a_mismatched_nonce_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        token = make_token(keys, nonce="nonce-from-an-earlier-login")
        with pytest.raises(OidcError, match="nonce"):
            validate(token, jwks)

    def test_a_missing_nonce_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        """An IdP that omits nonce must not silently downgrade the check."""
        with pytest.raises(OidcError, match="nonce"):
            validate(make_token(keys, nonce=None), jwks)

    def test_an_empty_nonce_is_rejected(self, keys: Any, jwks: PyJWKSet) -> None:
        with pytest.raises(OidcError, match="nonce"):
            validate(make_token(keys, nonce=""), jwks)

    def test_replaying_a_token_into_a_different_login_fails(
        self, keys: Any, jwks: PyJWKSet
    ) -> None:
        """A token captured from one login is not usable in the next.

        Same user, same audience, same issuer, unexpired — only the nonce of the
        in-flight authentication differs.
        """
        captured = make_token(keys, nonce="login-1-nonce")
        with pytest.raises(OidcError, match="nonce"):
            validate(captured, jwks, nonce="login-2-nonce")


class TestFailuresAreNotAnOracle:
    def test_every_rejection_raises_the_same_type(self, keys: Any, jwks: PyJWKSet) -> None:
        """A caller cannot accidentally branch on the reason and leak it.

        The reason is preserved in the message for the audit log, but the type is
        uniform so the HTTP layer has nothing to switch on.
        """
        cases = [
            make_token(keys, audience="other"),
            make_token(keys, issuer="https://evil.example.com"),
            make_token(keys, nonce="wrong"),
            make_token(keys, expires_at=NOW - dt.timedelta(hours=1)),
            make_token(keys, kid=FOREIGN_KID),
        ]
        for token in cases:
            with pytest.raises(OidcError):
                validate(token, jwks)
