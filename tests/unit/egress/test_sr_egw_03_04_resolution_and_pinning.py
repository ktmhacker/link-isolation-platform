"""SR-EGW-03 and SR-EGW-04: post-resolution policy and pinned-IP connect.

    SR-EGW-03 — URL policy MUST be applied **after** DNS resolution, to every
    resolved address in the answer set.
    *Test: hostname resolving to both a public and a private A record is
    rejected.*

    SR-EGW-04 — The gateway MUST connect to the pinned resolved IP; the browser
    MUST NOT perform its own DNS resolution.
    *Test: DNS-rebinding test with TTL=0 flipping public→private between
    resolution and connect.*

Both requirements are about the same gap, from two sides. SR-EGW-03 closes the
one where the filter looks at a *different answer* than the connection uses
(split-horizon, round-robin, an answer set the attacker stuffed a private record
into). SR-EGW-04 closes the one where the filter looks at the *same answer at a
different time* (TTL 0, and a second lookup between check and connect).

The rebinding proof here is structural rather than temporal. A test that sleeps
between the check and the connect and hopes the record flipped is a test that
passes on a fast machine for the wrong reason. :class:`StaticResolver` flips on a
schedule the test states, and the assertion is that the gateway asked **once** —
because a component that resolves once cannot lose a race it never enters.
"""

from __future__ import annotations

import ipaddress

import pytest

from ilip.egress.policy import DenyReason, EgressPolicy, parse_networks
from ilip.egress.resolver import (
    EgressDenied,
    ScreenedTarget,
    StaticResolver,
    SystemResolver,
    screen_target,
)

pytestmark = pytest.mark.security


@pytest.fixture
def policy() -> EgressPolicy:
    return EgressPolicy()


async def screen(
    resolver: StaticResolver,
    policy: EgressPolicy,
    *,
    host: str = "target.test",
    port: int = 80,
    scheme: str = "http",
) -> ScreenedTarget:
    return await screen_target(
        resolver=resolver, policy=policy, scheme=scheme, host=host, port=port
    )


class TestPolicyIsAppliedAfterResolution:
    async def test_a_hostname_resolving_to_a_private_address_is_refused(
        self, policy: EgressPolicy
    ) -> None:
        """The name says nothing. `localtest.me` is a real, publicly registered
        domain whose A record is 127.0.0.1, and no name-based check catches it."""
        resolver = StaticResolver({"innocuous.test": ["127.0.0.1"]})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="innocuous.test")
        assert caught.value.reason is DenyReason.loopback
        assert caught.value.address == ipaddress.ip_address("127.0.0.1")

    async def test_a_mixed_answer_set_is_refused(self, policy: EgressPolicy) -> None:
        """The requirement's own worked example. Which of the two a resolver
        returns first is not something the gateway decides."""
        resolver = StaticResolver({"mixed.test": ["93.184.216.34", "10.0.0.7"]})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="mixed.test")
        assert caught.value.reason is DenyReason.private

    async def test_the_private_answer_first_is_equally_refused(
        self, policy: EgressPolicy
    ) -> None:
        resolver = StaticResolver({"mixed.test": ["10.0.0.7", "93.184.216.34"]})
        with pytest.raises(EgressDenied):
            await screen(resolver, policy, host="mixed.test")

    async def test_a_dual_stack_answer_with_a_private_v6_record_is_refused(
        self, policy: EgressPolicy
    ) -> None:
        """The half of the answer set an IPv4-only filter never looks at."""
        resolver = StaticResolver({"dual.test": ["93.184.216.34", "::1"]})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="dual.test")
        assert caught.value.reason is DenyReason.loopback

    async def test_an_all_public_answer_survives_whole(self, policy: EgressPolicy) -> None:
        resolver = StaticResolver({"good.test": ["93.184.216.34", "93.184.216.35"]})
        target = await screen(resolver, policy, host="good.test")
        assert target.addresses == (
            ipaddress.ip_address("93.184.216.34"),
            ipaddress.ip_address("93.184.216.35"),
        )

    async def test_an_unresolvable_name_is_a_denial(self, policy: EgressPolicy) -> None:
        resolver = StaticResolver({})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="nowhere.test")
        assert caught.value.reason is DenyReason.unresolvable

    async def test_an_empty_answer_is_a_denial(self, policy: EgressPolicy) -> None:
        resolver = StaticResolver({"void.test": []})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="void.test")
        assert caught.value.reason is DenyReason.unresolvable


class TestRebinding:
    """SR-EGW-04. The flip happens; the gateway is not there for it."""

    async def test_the_target_carries_the_address_that_was_screened(
        self, policy: EgressPolicy
    ) -> None:
        resolver = StaticResolver(
            {"rebind.test": [["93.184.216.34"], ["127.0.0.1"], ["127.0.0.1"]]}
        )
        target = await screen(resolver, policy, host="rebind.test")
        assert target.pinned == ipaddress.ip_address("93.184.216.34")

    async def test_resolution_happens_exactly_once(self, policy: EgressPolicy) -> None:
        """The whole of the defence, stated as a number.

        A second lookup is the only thing a TTL-0 flip can exploit. There is no
        second lookup — and the connect path takes addresses, so it has no way
        to perform one.
        """
        resolver = StaticResolver({"rebind.test": [["93.184.216.34"], ["127.0.0.1"]]})
        await screen(resolver, policy, host="rebind.test")
        assert resolver.calls == {"rebind.test": 1}

    async def test_the_screened_target_exposes_no_hostname_to_connect_by(self) -> None:
        """Structural, not procedural.

        `ScreenedTarget` carries `addresses`. It has no `resolve()` and no
        constructor taking only a name, so a future connect path cannot
        accidentally re-resolve: there is nothing to call.
        """
        assert not hasattr(ScreenedTarget, "resolve")
        assert "addresses" in ScreenedTarget.__slots__
        assert callable(ScreenedTarget.connect_targets)

    async def test_a_flip_to_private_on_the_second_lookup_is_caught_if_it_ever_happens(
        self, policy: EgressPolicy
    ) -> None:
        """Defence in depth for the case the gateway *does* look twice — a new
        request for the same host, which is a new screening and must be judged
        on the answer it gets, not on the earlier verdict.
        """
        resolver = StaticResolver({"rebind.test": [["93.184.216.34"], ["127.0.0.1"]]})
        first = await screen(resolver, policy, host="rebind.test")
        assert first.pinned == ipaddress.ip_address("93.184.216.34")
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="rebind.test")
        assert caught.value.reason is DenyReason.loopback

    async def test_there_is_no_verdict_cache_to_poison(self, policy: EgressPolicy) -> None:
        """A cache keyed by hostname would turn one allowed answer into a
        standing permission for every later answer — which is rebinding with the
        gateway doing the work."""
        resolver = StaticResolver(
            {"flip.test": [["93.184.216.34"], ["10.0.0.1"], ["93.184.216.34"]]}
        )
        await screen(resolver, policy, host="flip.test")
        with pytest.raises(EgressDenied):
            await screen(resolver, policy, host="flip.test")
        assert (
            await screen(resolver, policy, host="flip.test")
        ).pinned == ipaddress.ip_address("93.184.216.34")


class TestLiteralsAreNotResolved:
    async def test_an_address_literal_bypasses_dns_entirely(self, policy: EgressPolicy) -> None:
        resolver = StaticResolver({})
        target = await screen(resolver, policy, host="93.184.216.34")
        assert target.pinned == ipaddress.ip_address("93.184.216.34")
        assert resolver.calls == {}

    @pytest.mark.parametrize(
        ("literal", "reason"),
        [
            ("127.0.0.1", DenyReason.loopback),
            ("2130706433", DenyReason.loopback),
            ("0177.0.0.1", DenyReason.loopback),
            ("0x7f000001", DenyReason.loopback),
            ("127.1", DenyReason.loopback),
            ("169.254.169.254", DenyReason.metadata),
            ("[::1]", DenyReason.loopback),
            ("[::ffff:127.0.0.1]", DenyReason.ipv4_mapped),
            ("[64:ff9b::7f00:1]", DenyReason.nat64),
        ],
    )
    async def test_an_encoded_literal_is_refused_without_a_lookup(
        self, policy: EgressPolicy, literal: str, reason: DenyReason
    ) -> None:
        """The dangerous case: if these reached the resolver, `getaddrinfo`
        would accept the integer and octal forms and answer 127.0.0.1 — for a
        host policy had already decided was a name."""
        resolver = StaticResolver({})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host=literal)
        assert caught.value.reason is reason
        assert resolver.calls == {}


class TestTheCheapestChecksRunFirst:
    async def test_a_refused_scheme_never_reaches_dns(self, policy: EgressPolicy) -> None:
        """Otherwise a `gopher://` redirect is a way to make the gateway
        perform lookups on the attacker's behalf."""
        resolver = StaticResolver({"target.test": ["93.184.216.34"]})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, scheme="gopher")
        assert caught.value.reason is DenyReason.scheme_not_allowed
        assert resolver.calls == {}

    async def test_a_refused_port_never_reaches_dns(self, policy: EgressPolicy) -> None:
        resolver = StaticResolver({"target.test": ["93.184.216.34"]})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, port=6379)
        assert caught.value.reason is DenyReason.port_not_allowed
        assert resolver.calls == {}


class TestTheAllowListReachesTheFixtureNetwork:
    async def test_a_fixture_host_on_the_bridge_is_reachable(self) -> None:
        policy = EgressPolicy(allow_networks=parse_networks("172.28.0.0/16"))
        resolver = StaticResolver({"fixture-site": ["172.28.0.10"]})
        target = await screen(resolver, policy, host="fixture-site")
        assert target.pinned == ipaddress.ip_address("172.28.0.10")

    async def test_and_the_metadata_address_still_is_not(self) -> None:
        policy = EgressPolicy(allow_networks=parse_networks("0.0.0.0/0"))
        resolver = StaticResolver({"evil.test": ["169.254.169.254"]})
        with pytest.raises(EgressDenied) as caught:
            await screen(resolver, policy, host="evil.test")
        assert caught.value.reason is DenyReason.metadata


class TestTheSystemResolver:
    """The production resolver, against names that need no network."""

    async def test_it_resolves_localhost_and_the_policy_then_refuses_it(
        self, policy: EgressPolicy
    ) -> None:
        resolver = SystemResolver()
        addresses = await resolver.resolve("localhost", 80)
        assert addresses
        assert all(address.is_loopback for address in addresses)
        assert policy.check_addresses(list(addresses)).reason is DenyReason.loopback

    async def test_a_name_that_cannot_resolve_is_a_denial_not_a_crash(self) -> None:
        resolver = SystemResolver()
        with pytest.raises(EgressDenied) as caught:
            await resolver.resolve("this-name-does-not-exist.invalid", 80)
        assert caught.value.reason is DenyReason.unresolvable
