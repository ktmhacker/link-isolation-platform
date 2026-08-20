"""SR-EGW-05: policy is re-evaluated on every redirect and every new host.

    Policy MUST be re-evaluated on every redirect and every new host, including
    cross-scheme redirects; non-`http(s)` schemes MUST be refused.
    *Test: redirect-chain fixtures ending at `127.0.0.1`, `file://`, `gopher://`.*

The requirement's fixtures are the classes below, run against a real gateway on
a real socket.

There are two independent mechanisms and both are tested, because each covers a
case the other does not:

**The next request is screened.** A browser behind a proxy re-issues the request
for the redirect target *through the proxy*, so the second hop is screened like a
first hop. This is the mechanism that works for HTTPS, where the gateway cannot
read the response at all.

**The `Location` is screened before the browser sees it.** For plaintext the
gateway reads the 3xx itself and refuses to relay one that points somewhere
policy would deny. That is not redundant: without it, a 302 to
``http://10.0.0.5:8080/`` reaches the page, and a page that learns an internal
host answers has performed reconnaissance whether or not the fetch that follows
succeeds.

The final chain test walks a real four-hop redirect through the proxy hop by hop,
the way Chromium would, and asserts the chain dies at the hop that leaves public
space rather than at some later point.
"""

from __future__ import annotations

import pytest

from ilip.egress.policy import DenyReason

from .conftest import (
    TARGET_HOST,
    Harness,
    Origin,
    build_response,
    header_of,
    status_of,
)

pytestmark = pytest.mark.security

REASON_HEADER = "x-ilip-egress-reason"
DECISION_HEADER = "x-ilip-egress-decision"


@pytest.fixture
def answers() -> dict[str, object]:
    """The chain's hosts. `internal.test` is the split-horizon name: a perfectly
    ordinary hostname whose A record points inside."""
    return {
        TARGET_HOST: ["93.184.216.34"],
        "hop2.test": ["93.184.216.35"],
        "hop3.test": ["93.184.216.36"],
        "internal.test": ["10.0.0.5"],
        "loopback.test": ["127.0.0.1"],
        "metadata.test": ["169.254.169.254"],
    }


class TestARedirectToADeniedHostIsNotRelayed:
    @pytest.mark.parametrize(
        ("location", "reason"),
        [
            ("http://loopback.test/", DenyReason.loopback),
            ("http://127.0.0.1/", DenyReason.loopback),
            ("http://127.0.0.1:8080/admin", DenyReason.loopback),
            ("http://[::1]/", DenyReason.loopback),
            ("http://internal.test/", DenyReason.private),
            ("http://10.0.0.5/", DenyReason.private),
            ("http://192.168.1.1/", DenyReason.private),
            ("http://metadata.test/latest/meta-data/", DenyReason.metadata),
            ("http://169.254.169.254/latest/meta-data/iam/", DenyReason.metadata),
            ("http://[fd00:ec2::254]/latest/", DenyReason.metadata),
            # The encoded spellings, on the hop that never passed intake.
            ("http://2130706433/", DenyReason.loopback),
            ("http://0177.0.0.1/", DenyReason.loopback),
            ("http://0x7f000001/", DenyReason.loopback),
            ("http://127.1/", DenyReason.loopback),
            ("http://0xa9fea9fe/latest/", DenyReason.metadata),
            # Ports outside the allowlist, on a public host.
            ("http://hop2.test:6379/", DenyReason.port_not_allowed),
            ("http://hop2.test:22/", DenyReason.port_not_allowed),
        ],
    )
    async def test_the_redirect_is_refused(
        self, harness: Harness, origin: Origin, location: str, reason: DenyReason
    ) -> None:
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": location}
        )
        response = await harness.get()

        assert status_of(response) == 403
        assert header_of(response, DECISION_HEADER) == "deny"
        assert header_of(response, REASON_HEADER) == reason.value
        assert location.encode() not in response, (
            "the Location leaked to the caller in the refusal body"
        )

    @pytest.mark.parametrize(
        "location",
        [
            "file:///etc/passwd",
            "file://localhost/etc/shadow",
            "gopher://127.0.0.1:6379/_SET%20x%20y",
            "gopher://hop2.test:70/1",
            "ftp://hop2.test/etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "javascript:fetch('http://169.254.169.254/')",
            "ws://hop2.test/socket",
            "dict://127.0.0.1:11211/stat",
            "ldap://127.0.0.1:389/",
        ],
    )
    async def test_a_cross_scheme_redirect_is_refused(
        self, harness: Harness, origin: Origin, location: str
    ) -> None:
        """`gopher://` to a Redis port is the canonical SSRF-to-RCE chain, and
        `file://` is the canonical read-the-host chain. Neither needs a DNS
        answer to be dangerous, and neither gets one."""
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": location}
        )
        response = await harness.get()

        assert status_of(response) == 403
        assert header_of(response, REASON_HEADER) == DenyReason.scheme_not_allowed.value

    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    async def test_every_redirect_status_is_screened(
        self, harness: Harness, origin: Origin, status: int
    ) -> None:
        """307 and 308 preserve the method and body, so a filter that only looks
        at 301/302 forwards the interesting half of the traffic."""
        origin.response = build_response(
            status=status, phrase="Redirect", headers={"location": "http://127.0.0.1/"}
        )
        assert status_of(await harness.get()) == 403


class TestAPermittedRedirectIsRelayedUnchanged:
    async def test_the_browser_receives_the_three_oh_two(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The gateway does not follow redirects. It screens the target and
        hands the 302 back, so the next hop arrives as a fresh proxy request and
        is screened as a first hop would be."""
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": "http://hop2.test/next"}
        )
        response = await harness.get()

        assert status_of(response) == 302
        assert header_of(response, "location") == "http://hop2.test/next"
        assert header_of(response, DECISION_HEADER) == "allow"

    async def test_a_relative_location_stays_on_the_screened_host(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": "/somewhere/else"}
        )
        response = await harness.get()
        assert status_of(response) == 302
        assert header_of(response, "location") == "/somewhere/else"

    async def test_a_protocol_relative_location_inherits_the_scheme_and_is_screened(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": "//127.0.0.1/admin"}
        )
        response = await harness.get()
        assert status_of(response) == 403
        assert header_of(response, REASON_HEADER) == DenyReason.loopback.value


class TestEveryNewHostIsScreened:
    """The mechanism that carries the requirement for HTTPS, where the gateway
    reads nothing: each hop is a separate proxy request."""

    async def test_a_second_request_to_a_denied_host_is_refused(self, harness: Harness) -> None:
        assert status_of(await harness.get()) == 200
        response = await harness.get(url="http://internal.test/")
        assert status_of(response) == 403
        assert header_of(response, REASON_HEADER) == DenyReason.private.value

    async def test_an_allowed_first_hop_does_not_licence_the_second(
        self, harness: Harness
    ) -> None:
        """There is no per-job allowance and no host cache. Each request is
        screened on its own answer."""
        assert status_of(await harness.get(url=f"http://{TARGET_HOST}/a")) == 200
        assert status_of(await harness.get(url="http://loopback.test/b")) == 403
        assert status_of(await harness.get(url=f"http://{TARGET_HOST}/c")) == 200

    async def test_a_connect_tunnel_to_a_denied_host_is_refused(self, harness: Harness) -> None:
        """The HTTPS shape. A redirect to a new host makes the browser issue a
        new CONNECT, and that is where the screening happens."""
        raw = (
            b"CONNECT internal.test:443 HTTP/1.1\r\n"
            b"host: internal.test:443\r\n"
            b"x-ilip-egress-token: " + harness.token().encode() + b"\r\n\r\n"
        )
        response = await harness.request(raw)
        assert status_of(response) == 403
        assert header_of(response, REASON_HEADER) == DenyReason.private.value


class TestTheFullChain:
    async def test_a_chain_ending_at_loopback_dies_at_the_hop_that_leaves_public_space(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The requirement's headline fixture, walked the way a browser walks it.

        Four hops: two public, then a 302 to loopback. The chain must end at hop
        three — the *refusal* of the private target — not at hop four with a
        connection that was made and then regretted.
        """
        chain = {
            f"http://{TARGET_HOST}/1": "http://hop2.test/2",
            "http://hop2.test/2": "http://hop3.test/3",
            "http://hop3.test/3": "http://loopback.test/4",
        }
        visited: list[str] = []
        url = f"http://{TARGET_HOST}/1"

        for _ in range(6):
            origin.response = build_response(
                status=302, phrase="Found", headers={"location": chain[url]}
            )
            response = await harness.get(url=url)
            visited.append(url)
            if status_of(response) != 302:
                break
            location = header_of(response, "location")
            assert location is not None
            url = location
        else:  # pragma: no cover - the loop must terminate
            pytest.fail("the chain never terminated")

        assert visited == [
            f"http://{TARGET_HOST}/1",
            "http://hop2.test/2",
            "http://hop3.test/3",
        ]
        assert status_of(response) == 403
        assert header_of(response, REASON_HEADER) == DenyReason.loopback.value

        # And the connection to the loopback address was never opened.
        assert all(str(address) != "127.0.0.1" for address, _ in harness.connects)

    async def test_a_redirect_loop_is_cut_by_the_gateway(
        self, harness: Harness, origin: Origin
    ) -> None:
        """A per-job hop counter, so a self-referential 302 cannot spend the
        job's whole budget on one host that policy is perfectly happy with."""
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": f"http://{TARGET_HOST}/loop"}
        )
        token = harness.token(job_id="loop-job")
        statuses = [
            status_of(await harness.get(url=f"http://{TARGET_HOST}/loop", token=token))
            for _ in range(harness.gateway.config.max_redirects + 2)
        ]
        assert statuses[0] == 302
        assert statuses[-1] == 502
        assert statuses.count(302) == harness.gateway.config.max_redirects

    async def test_the_counter_is_per_job(self, harness: Harness, origin: Origin) -> None:
        """One job exhausting its redirects must not refuse another's first hop."""
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": f"http://{TARGET_HOST}/loop"}
        )
        exhausted = harness.token(job_id="job-a")
        for _ in range(harness.gateway.config.max_redirects + 1):
            await harness.get(url=f"http://{TARGET_HOST}/loop", token=exhausted)

        fresh = harness.token(job_id="job-b")
        assert (
            status_of(await harness.get(url=f"http://{TARGET_HOST}/loop", token=fresh)) == 302
        )


class TestTheDenialIsRecorded:
    async def test_the_connection_log_carries_the_reason_and_the_hop(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = build_response(
            status=302, phrase="Found", headers={"location": "http://169.254.169.254/latest/"}
        )
        await harness.get()

        denials = harness.log.denials()
        assert denials, "a refused redirect left no record"
        assert denials[-1].reason == DenyReason.metadata.value
        assert denials[-1].host == "169.254.169.254"
        assert denials[-1].trace_id == "trace-1"
