"""SR-EGW-06 and SR-EGW-07: what the target learns, and what it is told.

    SR-EGW-06 — No user-identifying data may leave the gateway: no user cookies,
    no endpoint IP, no org headers, no `X-Forwarded-For` disclosing the
    submitter. *Test: echo-server fixture asserts on received headers and source
    IP.*

    SR-EGW-07 — The outbound fingerprint MUST be a controlled, configurable
    profile (UA, languages, timezone, viewport), consistent across runs unless
    deliberately rotated. *Test: fingerprint echo test.*

The fixture origin here **is** the echo server: it records the raw request it
received, and the assertions are on those bytes. That distinction matters — a
test that asserted on the dict :func:`outbound_headers` returned would pass even
if the proxy then ignored it, and the header that reaches the target is the only
one that exists as far as this requirement is concerned. :class:`TestTheHelper`
covers the function directly as well, because a unit that is only tested through
a socket is a unit whose edge cases are untested.

The source-IP half of SR-EGW-06 is structural and is asserted where it can be:
the connection to the target is opened by the gateway from the gateway's own
socket, so there is no path by which the submitter's address could travel except
a header — and the headers are what this file removes.
"""

from __future__ import annotations

import pytest

from ilip.egress.fingerprint import (
    DEFAULT_PROFILE,
    HOP_BY_HOP_HEADERS,
    IDENTITY_HEADERS,
    FingerprintProfile,
    outbound_headers,
)
from ilip.egress.tokens import TOKEN_HEADER

from .conftest import TARGET_HOST, Harness, Origin, received_headers, status_of

pytestmark = pytest.mark.security


class TestNothingIdentifyingLeaves:
    @pytest.mark.parametrize(
        ("header", "value"),
        [
            ("x-forwarded-for", "10.1.2.3"),
            ("x-forwarded-host", "intranet.corp.example"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-port", "8443"),
            ("x-real-ip", "10.1.2.3"),
            ("x-client-ip", "10.1.2.3"),
            ("x-originating-ip", "10.1.2.3"),
            ("true-client-ip", "10.1.2.3"),
            ("cf-connecting-ip", "10.1.2.3"),
            ("forwarded", "for=10.1.2.3;host=intranet.corp.example"),
            ("via", "1.1 ilip-egress"),
            ("from", "analyst@corp.example"),
            ("authorization", "Bearer an-internal-token"),
            ("proxy-authorization", "Basic ZGVtbzpkZW1v"),
            ("x-ilip-job-id", "job-1"),
            ("x-ilip-trace-id", "trace-1"),
            ("x-trace-id", "trace-1"),
            ("x-request-id", "req-1"),
            ("x-correlation-id", "corr-1"),
        ],
    )
    async def test_the_header_never_reaches_the_target(
        self, harness: Harness, origin: Origin, header: str, value: str
    ) -> None:
        assert status_of(await harness.get(headers={header: value})) == 200
        received = received_headers(origin)
        assert header not in received
        assert value.encode() not in origin.requests[0], (
            f"{header}'s value survived in the raw request"
        )

    async def test_the_egress_token_is_not_forwarded(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The one credential that is definitely on this path. Forwarded to the
        target it becomes a token the target can replay against the gateway."""
        token = harness.token()
        assert status_of(await harness.get(token=token)) == 200
        assert TOKEN_HEADER not in received_headers(origin)
        assert token.encode() not in origin.requests[0]

    async def test_the_host_header_is_the_screened_name_not_the_clients_claim(
        self, harness: Harness, origin: Origin
    ) -> None:
        """A request pinned to one address carrying another site's `Host` is
        virtual-host confusion, and the gateway is the component that must not
        be confused."""
        await harness.get(headers={"host": "bank.example.com"})
        assert received_headers(origin)["host"] == TARGET_HOST

    @pytest.mark.parametrize(
        "header", sorted(HOP_BY_HOP_HEADERS - {"connection", "transfer-encoding"})
    )
    async def test_hop_by_hop_headers_are_not_relayed(
        self, harness: Harness, origin: Origin, header: str
    ) -> None:
        """RFC 9110 §7.6.1. These describe the hop, not the message, and
        relaying them is how a connection-reuse bug becomes a framing bug."""
        await harness.get(headers={header: "keep-alive"})
        assert header not in received_headers(origin)

    async def test_a_request_transfer_encoding_is_refused_rather_than_stripped(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The one hop-by-hop header that cannot merely be dropped.

        Stripping it and relaying the body would send the origin a message whose
        framing no longer matches its bytes. Stripping it and relaying a
        Content-Length beside it is the CL.TE disagreement itself. So the
        request is refused — see `test_http_message_framing.py`.
        """
        response = await harness.get(headers={"transfer-encoding": "chunked"})
        assert status_of(response) == 400
        assert origin.requests == []

    async def test_the_connection_header_is_the_gateways_own(
        self, harness: Harness, origin: Origin
    ) -> None:
        await harness.get(headers={"connection": "keep-alive"})
        assert received_headers(origin)["connection"] == "close"


class TestWhatDoesTravel:
    async def test_an_ordinary_header_is_passed_through(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The gateway is not a content filter. What goes to an
        attacker-controlled server is a disclosure question, and headers that
        disclose nothing about us are the browser's business."""
        await harness.get(headers={"referer": "http://target.test/previous"})
        assert received_headers(origin)["referer"] == "http://target.test/previous"

    async def test_cookies_are_deliberately_kept(
        self, harness: Harness, origin: Origin
    ) -> None:
        """Documented decision, not an oversight. The detonation profile is
        fresh per submission, so every cookie here was set by the target during
        the run and is part of the behaviour under analysis. There is no user
        cookie in the zone to protect — that is guaranteed upstream, by never
        putting one there — and stripping site cookies would break observation
        of exactly the credential-harvest flows the platform exists to watch.
        """
        await harness.get(headers={"cookie": "session=set-by-the-target"})
        assert received_headers(origin)["cookie"] == "session=set-by-the-target"


class TestTheFingerprintIsTheProfile:
    async def test_the_user_agent_is_the_profiles(
        self, harness: Harness, origin: Origin
    ) -> None:
        await harness.get()
        assert received_headers(origin)["user-agent"] == DEFAULT_PROFILE.user_agent

    async def test_a_browser_supplied_user_agent_is_overwritten(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The browser is inside the detonation zone, so its headers are set in
        a place attacker-controlled code runs."""
        await harness.get(headers={"user-agent": "HeadlessChrome/129.0.0.0 ILIP-Scanner"})
        received = received_headers(origin)
        assert received["user-agent"] == DEFAULT_PROFILE.user_agent
        assert "ILIP" not in received["user-agent"]
        assert "Headless" not in received["user-agent"]

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("user-agent", DEFAULT_PROFILE.user_agent),
            ("accept-language", DEFAULT_PROFILE.accept_language),
            ("accept-encoding", DEFAULT_PROFILE.accept_encoding),
        ],
    )
    async def test_each_controlled_header_is_set(
        self, harness: Harness, origin: Origin, header: str, expected: str
    ) -> None:
        await harness.get(headers={header: "something-else"})
        assert received_headers(origin)[header] == expected

    async def test_the_profile_is_the_same_on_every_request(
        self, harness: Harness, origin: Origin
    ) -> None:
        """Consistency is the requirement, not plausibility alone. A profile
        that varies per request is a profile no real browser has."""
        for index in range(4):
            await harness.get(url=f"http://{TARGET_HOST}/page{index}")
        fingerprints = {
            (h["user-agent"], h["accept-language"], h["accept-encoding"])
            for h in (received_headers(origin, i) for i in range(4))
        }
        assert len(fingerprints) == 1

    def test_the_shipped_profile_does_not_announce_itself(self) -> None:
        """A cloaking kit's cheapest check. `HeadlessChrome` in the UA is the
        single most reliable automated-analyser tell there is."""
        lowered = DEFAULT_PROFILE.user_agent.lower()
        for tell in ("headless", "ilip", "bot", "crawler", "python", "curl", "scanner"):
            assert tell not in lowered

    def test_the_profile_carries_the_four_fields_the_requirement_names(self) -> None:
        recorded = DEFAULT_PROFILE.as_dict()
        assert {"user_agent", "accept_language", "timezone"} <= set(recorded)
        assert recorded["viewport_width"] and recorded["viewport_height"]


class TestTheHelper:
    """`outbound_headers` on its own, for the cases a socket test cannot reach."""

    def test_every_declared_identity_header_is_removed(self) -> None:
        incoming = dict.fromkeys(IDENTITY_HEADERS, "leak")
        result = outbound_headers(incoming, host="target.test")
        assert not (set(result) & IDENTITY_HEADERS)

    def test_case_does_not_help_a_header_survive(self) -> None:
        result = outbound_headers(
            {"X-Forwarded-For": "10.0.0.1", "AUTHORIZATION": "Bearer x"},
            host="target.test",
        )
        assert "x-forwarded-for" not in result
        assert "authorization" not in result

    def test_an_extra_stripped_header_is_honoured(self) -> None:
        result = outbound_headers(
            {"x-custom": "value"}, host="target.test", extra_stripped=["X-Custom"]
        )
        assert "x-custom" not in result

    def test_an_absent_accept_takes_the_profiles_default(self) -> None:
        assert outbound_headers({}, host="t")["accept"] == DEFAULT_PROFILE.accept

    def test_a_present_accept_is_left_alone(self) -> None:
        """`Accept` legitimately varies by subresource — a stylesheet request
        does not send the document `Accept`. Overwriting it would make every
        fetch look like a navigation, which is its own fingerprint."""
        result = outbound_headers({"accept": "image/webp,*/*"}, host="t")
        assert result["accept"] == "image/webp,*/*"

    def test_a_custom_profile_is_used_in_full(self) -> None:
        profile = FingerprintProfile(
            user_agent="Custom/1.0",
            accept_language="de-DE,de;q=0.9",
            accept="*/*",
            accept_encoding="identity",
            timezone="Europe/Berlin",
            viewport_width=1366,
            viewport_height=768,
            platform="Linux",
        )
        result = outbound_headers({}, profile, host="t")
        assert result["user-agent"] == "Custom/1.0"
        assert result["accept-language"] == "de-DE,de;q=0.9"
        assert result["accept-encoding"] == "identity"

    def test_the_settings_default_is_the_shipped_profile(self) -> None:
        """`Settings` leaves the fingerprint fields `None` on purpose, so this
        module stays the single answer to "what does ILIP look like on the
        wire". A default repeated in the config file would win silently."""
        from ilip.core.config import Settings
        from ilip.egress.__main__ import build_profile

        settings = Settings(_env_file=None)  # type: ignore[call-arg]
        assert settings.egress_user_agent is None
        assert build_profile(settings) == DEFAULT_PROFILE

    def test_an_override_replaces_only_what_it_names(self) -> None:
        from ilip.core.config import Settings
        from ilip.egress.__main__ import build_profile

        settings = Settings(_env_file=None, egress_timezone="Asia/Tokyo")  # type: ignore[call-arg]
        profile = build_profile(settings)
        assert profile.timezone == "Asia/Tokyo"
        assert profile.user_agent == DEFAULT_PROFILE.user_agent
