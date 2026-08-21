"""SR-EGW-11: no direct egress fallback, ever.

    If the gateway or its policy engine is unavailable, detonation MUST fail
    closed (no direct egress fallback). *Test: kill the gateway; jobs error, and
    no traffic reaches the fixture site.*

"Kill the gateway" is proved against a real stack in
``tests/integration/test_m4_egress.py`` — a process that is not running cannot be
unit-tested into not running. What is proved here is the harder half, which is
the *gateway that is running but cannot do its job*: no signing key, an
unresolvable target, a target it cannot reach, a malformed response it cannot
parse. Every one of those is a place where "let it through, we'll log it" is the
tempting behaviour and the wrong one.

The per-job token is in this file rather than its own because it is the same
requirement seen from the other end. A gateway that cannot verify a token must
refuse every request; a gateway that verifies tokens is a gateway whose log lines
name a job. Both are the difference between a policed egress path and an open
proxy on the one network where an open proxy is worst.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.egress.budgets import TransferLimits
from ilip.egress.fingerprint import DEFAULT_PROFILE
from ilip.egress.policy import EgressPolicy
from ilip.egress.proxy import GatewayConfig
from ilip.egress.tokens import (
    EgressTokenError,
    TokenRejection,
    issue_token,
    verify_token,
)

from .conftest import SECRET, TARGET_HOST, Harness, Origin, header_of, status_of

pytestmark = pytest.mark.security

REASON_HEADER = "x-ilip-egress-reason"


class TestAGatewayWithNoSigningKey:
    """The empty secret store, on the one component where it means "off"."""

    @pytest.fixture
    def gateway_config(self, limits: TransferLimits) -> GatewayConfig:
        return GatewayConfig(
            policy=EgressPolicy(),
            limits=limits,
            profile=DEFAULT_PROFILE,
            token_secret=None,
        )

    async def test_it_refuses_every_request(self, harness: Harness) -> None:
        response = await harness.get(token=None)
        assert status_of(response) == 503
        assert header_of(response, REASON_HEADER) == "gateway_not_configured"

    async def test_a_valid_looking_token_does_not_help(self, harness: Harness) -> None:
        response = await harness.get(
            token=issue_token(
                secret=SECRET, job_id="j", trace_id="t", ttl=dt.timedelta(minutes=5)
            )
        )
        assert status_of(response) == 503

    async def test_no_connection_is_made_to_the_target(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The clause that matters: refused *before* anything is fetched, not
        fetched and then refused."""
        await harness.get(token=None)
        assert harness.connects == []
        assert origin.requests == []

    async def test_a_connect_tunnel_is_refused_too(self, harness: Harness) -> None:
        raw = (
            f"CONNECT {TARGET_HOST}:443 HTTP/1.1\r\nhost: {TARGET_HOST}:443\r\n\r\n"
        ).encode()
        assert status_of(await harness.request(raw)) == 503

    async def test_healthz_still_answers_and_says_it_is_not_ready(
        self, harness: Harness
    ) -> None:
        """The process must still be observable. An unconfigured gateway that
        also fails its health check looks like a crash loop, and an operator
        chasing a crash loop is not reading the line that says why."""
        response = await harness.request(b"GET /healthz HTTP/1.1\r\nhost: gateway\r\n\r\n")
        assert status_of(response) == 200
        assert b'"egress_ready":false' in response

    def test_the_configuration_reports_itself_as_not_ready(
        self, gateway_config: GatewayConfig
    ) -> None:
        assert not gateway_config.ready


class TestTheGatewayCannotBeTalkedPastWithoutAToken:
    async def test_no_token_is_challenged_not_silently_refused(self, harness: Harness) -> None:
        """**407, not 403** — and the distinction is functional, not cosmetic.

        SR-EGW-11 requires the gateway to fail closed, and it still does: no
        connection is attempted (asserted below). But a browser never volunteers
        `Proxy-Authorization`; it sends the request bare and attaches credentials
        only after a 407 naming a scheme it understands. Answering 403 to a bare
        request means Chromium never retries, so a correctly configured proxy
        password is never sent at all — which is how M5's first real detonations
        came back as forbidden pages that looked like policy decisions.

        Fail-closed means "nothing gets out without a valid token". It does not
        mean "refuse in a way no client can recover from".
        """
        response = await harness.get(token=None)
        assert status_of(response) == 407
        assert header_of(response, REASON_HEADER) == "proxy_authentication_required"
        # RFC 9110 §11.7.1: a 407 without this header is not a challenge.
        assert "basic" in (header_of(response, "proxy-authenticate") or "").lower()

    async def test_the_challenge_still_connects_to_nothing(self, harness: Harness) -> None:
        """The half that SR-EGW-11 actually cares about."""
        await harness.get(token=None)
        assert harness.connects == []

    @pytest.mark.parametrize(
        "presented",
        [
            "",
            "garbage",
            "v1.aaa.bbb.999",
            "v1.aaa.bbb.999.ccc.ddd",
            "v2.aaa.bbb.999.ccc",
            "....",
        ],
    )
    async def test_a_malformed_token_is_a_refusal(
        self, harness: Harness, presented: str
    ) -> None:
        response = await harness.get(token=presented or "x")
        assert status_of(response) == 403

    async def test_a_token_signed_with_another_key_is_a_refusal(self, harness: Harness) -> None:
        forged = issue_token(
            secret="a-different-signing-key",  # pragma: allowlist secret
            job_id="job-1",
            trace_id="trace-1",
            ttl=dt.timedelta(minutes=5),
        )
        assert status_of(await harness.get(token=forged)) == 403

    async def test_an_expired_token_is_a_refusal(self, harness: Harness) -> None:
        expired = issue_token(
            secret=SECRET,
            job_id="job-1",
            trace_id="trace-1",
            ttl=dt.timedelta(seconds=1),
            now=dt.datetime.now(dt.UTC) - dt.timedelta(hours=1),
        )
        assert status_of(await harness.get(token=expired)) == 403

    async def test_the_refusal_does_not_say_which_half_failed(self, harness: Harness) -> None:
        """Telling a caller its token was well-formed but expired, rather than
        simply invalid, tells an attacker which half of a forgery was working."""
        expired = issue_token(
            secret=SECRET,
            job_id="j",
            trace_id="t",
            ttl=dt.timedelta(seconds=1),
            now=dt.datetime.now(dt.UTC) - dt.timedelta(hours=1),
        )
        forged = issue_token(
            secret="other", job_id="j", trace_id="t", ttl=dt.timedelta(minutes=5)
        )
        bodies = {
            (await harness.get(token=candidate)).split(b"\r\n\r\n", 1)[1]
            for candidate in (expired, forged, "nonsense")
        }
        assert len(bodies) == 1

    async def test_a_bearer_proxy_authorization_is_accepted(self, harness: Harness) -> None:
        """What a browser configured with proxy credentials actually sends."""
        response = await harness.get(
            token=None, headers={"proxy-authorization": f"Bearer {harness.token()}"}
        )
        assert status_of(response) == 200

    async def test_a_refused_request_reaches_no_target(
        self, harness: Harness, origin: Origin
    ) -> None:
        await harness.get(token="forged")
        assert harness.connects == []
        assert origin.requests == []


class TestTheTokenItself:
    def test_a_fresh_token_verifies_and_carries_its_job_and_trace(self) -> None:
        token = issue_token(
            secret=SECRET, job_id="job-7", trace_id="trace-7", ttl=dt.timedelta(minutes=5)
        )
        verified = verify_token(token, secret=SECRET)
        assert verified.job_id == "job-7"
        assert verified.trace_id == "trace-7"

    @pytest.mark.parametrize("position", range(4))
    def test_tampering_with_any_field_invalidates_it(self, position: int) -> None:
        token = issue_token(
            secret=SECRET, job_id="job-7", trace_id="trace-7", ttl=dt.timedelta(minutes=5)
        )
        parts = token.split(".")
        parts[position] = parts[position][:-1] + ("Z" if parts[position][-1] != "Z" else "Y")
        with pytest.raises(EgressTokenError):
            verify_token(".".join(parts), secret=SECRET)

    def test_the_signature_is_checked_before_the_payload_is_parsed(self) -> None:
        """Parsing an unverified payload is how a signature check ends up being
        performed on data whose shape the attacker chose."""
        token = issue_token(
            secret=SECRET, job_id="j", trace_id="t", ttl=dt.timedelta(minutes=5)
        )
        version, _job, _trace, _expiry, signature = token.split(".")
        hostile = ".".join([version, "!!!not-base64!!!", "$$$", "not-a-number", signature])
        with pytest.raises(EgressTokenError) as caught:
            verify_token(hostile, secret=SECRET)
        assert caught.value.rejection is TokenRejection.bad_signature

    def test_expiry_is_enforced_to_the_second(self) -> None:
        issued = dt.datetime(2026, 8, 19, 12, 0, 0, tzinfo=dt.UTC)
        token = issue_token(
            secret=SECRET,
            job_id="j",
            trace_id="t",
            ttl=dt.timedelta(seconds=60),
            now=issued,
        )
        assert verify_token(token, secret=SECRET, now=issued + dt.timedelta(seconds=59))
        with pytest.raises(EgressTokenError) as caught:
            verify_token(token, secret=SECRET, now=issued + dt.timedelta(seconds=60))
        assert caught.value.rejection is TokenRejection.expired

    def test_an_unconfigured_secret_rejects_rather_than_accepts(self) -> None:
        """The direction of the failure is the whole requirement. A gateway with
        no key must have no egress, not unauthenticated egress."""
        token = issue_token(
            secret=SECRET, job_id="j", trace_id="t", ttl=dt.timedelta(minutes=5)
        )
        for absent in (None, ""):
            with pytest.raises(EgressTokenError) as caught:
                verify_token(token, secret=absent)
            assert caught.value.rejection is TokenRejection.not_configured

    def test_a_token_cannot_be_minted_without_a_key_either(self) -> None:
        with pytest.raises(EgressTokenError):
            issue_token(secret="", job_id="j", trace_id="t", ttl=dt.timedelta(minutes=5))

    def test_the_token_carries_no_identity(self) -> None:
        """SR-DET-02 permits `egress_token` in the job descriptor. It must
        therefore be as free of user, device and tenant data as the descriptor
        it travels in."""
        token = issue_token(
            secret=SECRET,
            job_id="job-7",
            trace_id="trace-7",
            ttl=dt.timedelta(minutes=5),
        )
        verified = verify_token(token, secret=SECRET)
        assert set(vars(type(verified))["__slots__"]) == {
            "job_id",
            "trace_id",
            "expires_at",
        }


class TestEveryOtherFailureIsAlsoADenial:
    async def test_an_unresolvable_host_is_refused(self, harness: Harness) -> None:
        response = await harness.get(url="http://nowhere.test/")
        assert status_of(response) == 502
        assert header_of(response, REASON_HEADER) == "unresolvable"

    async def test_an_unreachable_upstream_is_refused(self, harness: Harness) -> None:
        async def refuse(*args: object, **kwargs: object) -> tuple[object, object]:
            raise OSError("connection refused")

        harness.gateway._connector = refuse  # type: ignore[assignment]
        response = await harness.get()
        assert status_of(response) == 502
        assert header_of(response, REASON_HEADER) == "upstream_unreachable"

    async def test_an_unparseable_response_is_not_relayed(
        self, harness: Harness, origin: Origin
    ) -> None:
        """A response the gateway cannot read is a response whose framing it
        cannot enforce, and relaying it verbatim would mean relaying whatever
        the next parser along decides it means."""
        origin.response = b"this is not HTTP at all\r\n\r\nbody"
        response = await harness.get()
        assert not response or status_of(response) != 200

    async def test_a_request_the_gateway_cannot_parse_is_refused(
        self, harness: Harness
    ) -> None:
        response = await harness.request(b"GARBAGE\r\n\r\n")
        assert not response or status_of(response) != 200

    async def test_a_non_absolute_target_is_not_treated_as_a_proxy_request(
        self, harness: Harness
    ) -> None:
        """Origin-form is somebody talking to the gateway, not through it."""
        response = await harness.request(
            f"GET /page HTTP/1.1\r\nhost: {TARGET_HOST}\r\n\r\n".encode()
        )
        assert status_of(response) == 404
        assert harness.connects == []


class TestTheRequestTargetIsNotADeception:
    """`https://paypal.com@evil.tld` is the shape this platform exists to
    analyse, and the shape a proxy must never resolve as `paypal.com`."""

    @pytest.mark.parametrize(
        "netloc",
        ["user:pass@evil.tld", "paypal.com@evil.tld", "user@evil.tld", "@evil.tld"],
    )
    async def test_userinfo_on_the_request_line_is_refused_as_userinfo(
        self, harness: Harness, netloc: str
    ) -> None:
        """The reason matters as much as the refusal. Checked after the
        authority split, `user:pass@host` makes the parser rpartition on the
        wrong colon and report `malformed_authority` — still a refusal, but one
        that files a deliberate deception under "parse error"."""
        response = await harness.get(url=f"http://{netloc}/page")
        assert status_of(response) == 400
        assert header_of(response, REASON_HEADER) == "userinfo_in_request_target"

    async def test_no_connection_is_attempted(self, harness: Harness) -> None:
        await harness.get(url="http://paypal.com@evil.tld/")
        assert harness.connects == []


class TestTheListenDefaultFailsSafe:
    def test_the_gateway_does_not_bind_every_interface_by_default(self) -> None:
        """A default that is wrong in the unsafe direction is the one nobody
        notices. Bound to 0.0.0.0 the gateway is an open proxy on whichever of
        its networks is routable; bound to loopback it is merely useless until
        configured, which is a loud failure."""
        from ilip.core.config import Settings

        settings = Settings(_env_file=None)  # type: ignore[call-arg]
        assert settings.egress_listen_host == "127.0.0.1"
