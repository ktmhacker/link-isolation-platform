"""SR-EGW-02: the hostile-address corpus.

    Connections to private, loopback, link-local, multicast, reserved, CGNAT,
    and cloud-metadata ranges (IPv4 **and** IPv6, including IPv4-mapped and
    NAT64 forms) MUST be blocked at the gateway and at the network layer.

The requirement names its own verification method — a corpus test — and lists
the corpus. This file is that list, plus every spelling of it a browser accepts,
plus the cases that exist to prove the *escape hatch* cannot be widened into a
bypass.

The corpus is parametrised one address per case rather than looped inside one
test. Sixty addresses inside a single assertion is one test that tells you
something is broken; sixty tests tell you which encoding of which range.

**The network-layer half of the requirement is not asserted here** and cannot be:
it is a property of the Compose topology, and it is proved from inside a
container on the detonation network by ``tests/integration/test_m4_egress.py``.
"""

from __future__ import annotations

import ipaddress

import pytest

from ilip.core.addresses import parse_ip_literal
from ilip.egress.policy import DenyReason, EgressPolicy, parse_networks, parse_ports

pytestmark = pytest.mark.security


@pytest.fixture
def policy() -> EgressPolicy:
    return EgressPolicy()


#: (address, expected reason). Every entry SR-EGW-02 names, and the neighbours
#: that share its failure mode.
BLOCKED: list[tuple[str, DenyReason]] = [
    # -- IPv4, the ranges the requirement lists ------------------------------
    ("127.0.0.1", DenyReason.loopback),
    ("127.0.0.53", DenyReason.loopback),
    ("127.255.255.254", DenyReason.loopback),
    ("0.0.0.0", DenyReason.unspecified),
    ("0.1.2.3", DenyReason.unspecified),
    ("10.0.0.1", DenyReason.private),
    ("10.255.255.255", DenyReason.private),
    ("172.16.0.1", DenyReason.private),
    ("172.31.255.254", DenyReason.private),
    ("192.168.0.1", DenyReason.private),
    ("192.168.255.254", DenyReason.private),
    ("169.254.1.1", DenyReason.link_local),
    ("100.64.0.1", DenyReason.cgnat),
    ("100.127.255.254", DenyReason.cgnat),
    ("224.0.0.1", DenyReason.multicast),
    ("239.255.255.250", DenyReason.multicast),
    ("255.255.255.255", DenyReason.broadcast),
    ("240.0.0.1", DenyReason.reserved),
    ("192.0.0.1", DenyReason.reserved),
    ("192.0.2.5", DenyReason.documentation),
    ("198.51.100.5", DenyReason.documentation),
    ("203.0.113.5", DenyReason.documentation),
    ("198.18.0.1", DenyReason.benchmarking),
    ("192.88.99.1", DenyReason.reserved),
    # -- the metadata endpoints ----------------------------------------------
    ("169.254.169.254", DenyReason.metadata),
    ("169.254.170.2", DenyReason.metadata),
    ("100.100.100.200", DenyReason.metadata),
    ("192.0.0.192", DenyReason.metadata),
    ("fd00:ec2::254", DenyReason.metadata),
    # -- IPv6 -----------------------------------------------------------------
    ("::1", DenyReason.loopback),
    ("::", DenyReason.unspecified),
    ("fe80::1", DenyReason.link_local),
    ("fe80::dead:beef", DenyReason.link_local),
    ("febf:ffff::1", DenyReason.link_local),
    ("fc00::1", DenyReason.unique_local),
    ("fd12:3456:789a::1", DenyReason.unique_local),
    ("fdff:ffff::1", DenyReason.unique_local),
    ("ff02::1", DenyReason.multicast),
    ("ff05::1:3", DenyReason.multicast),
    ("2001:db8::1", DenyReason.documentation),
    ("2001:20::1", DenyReason.reserved),
    ("100::1", DenyReason.reserved),
    # -- the embedded and translated forms ------------------------------------
    ("::ffff:127.0.0.1", DenyReason.ipv4_mapped),
    ("::ffff:169.254.169.254", DenyReason.ipv4_mapped),
    ("::ffff:10.0.0.1", DenyReason.ipv4_mapped),
    ("::ffff:8.8.8.8", DenyReason.ipv4_mapped),
    ("::127.0.0.1", DenyReason.ipv4_mapped),
    ("64:ff9b::7f00:1", DenyReason.nat64),
    ("64:ff9b::a00:1", DenyReason.nat64),
    ("64:ff9b:1::1", DenyReason.nat64),
    ("2001::1", DenyReason.teredo),
    ("2002:7f00:1::1", DenyReason.six_to_four),
]


class TestTheCorpusIsBlocked:
    @pytest.mark.parametrize(("literal", "reason"), BLOCKED, ids=[a for a, _ in BLOCKED])
    def test_the_address_is_refused(
        self, policy: EgressPolicy, literal: str, reason: DenyReason
    ) -> None:
        verdict = policy.check_address(ipaddress.ip_address(literal))
        assert verdict.denied
        assert verdict.reason is reason
        assert verdict.address == ipaddress.ip_address(literal)

    def test_the_corpus_covers_every_reason_the_enum_declares(self) -> None:
        """A reason with no case is a range nobody proved is enforced."""
        address_reasons = {
            reason
            for reason in DenyReason
            if reason
            not in {
                DenyReason.scheme_not_allowed,
                DenyReason.port_not_allowed,
                DenyReason.unresolvable,
                DenyReason.no_allowed_address,
            }
        }
        assert address_reasons == {reason for _, reason in BLOCKED}


class TestPublicAddressesAreReachable:
    """The other direction, and the one that keeps the gate usable.

    A gateway that denies everything passes every test above and delivers no
    product. These are the addresses the platform exists to fetch.
    """

    @pytest.mark.parametrize(
        "literal",
        [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "172.15.255.255",  # one below 172.16/12
            "172.32.0.1",  # one above 172.31/12
            "100.63.255.255",  # one below the CGNAT block
            "100.128.0.1",  # one above it
            "9.255.255.255",
            "11.0.0.1",
            "169.253.255.255",
            "169.255.0.1",
            "2606:4700:4700::1111",
            "2a00:1450:4009:81f::200e",
        ],
    )
    def test_it_is_allowed(self, policy: EgressPolicy, literal: str) -> None:
        assert policy.check_address(ipaddress.ip_address(literal)).allowed


class TestTheBoundariesAreExact:
    """Off-by-one at a CIDR edge is how a range check ends up one address wide."""

    @pytest.mark.parametrize(
        ("inside", "outside", "reason"),
        [
            ("10.0.0.0", "9.255.255.255", DenyReason.private),
            ("10.255.255.255", "11.0.0.0", DenyReason.private),
            ("172.16.0.0", "172.15.255.255", DenyReason.private),
            ("172.31.255.255", "172.32.0.0", DenyReason.private),
            ("192.168.0.0", "192.167.255.255", DenyReason.private),
            ("192.168.255.255", "192.169.0.0", DenyReason.private),
            ("100.64.0.0", "100.63.255.255", DenyReason.cgnat),
            ("100.127.255.255", "100.128.0.0", DenyReason.cgnat),
            ("127.255.255.255", "128.0.0.0", DenyReason.loopback),
            ("0.255.255.255", "1.0.0.0", DenyReason.unspecified),
        ],
    )
    def test_the_edge_falls_where_the_cidr_says(
        self, policy: EgressPolicy, inside: str, outside: str, reason: DenyReason
    ) -> None:
        assert policy.check_address(ipaddress.ip_address(inside)).reason is reason
        assert policy.check_address(ipaddress.ip_address(outside)).allowed


class TestTheEncodedSpellings:
    """SR-EGW-02's last clause: decimal, octal and hex IPv4.

    These are not addresses to Python and are addresses to `inet_aton`, which is
    what every browser and every `getaddrinfo` call ultimately uses. A filter
    that asks `ipaddress.ip_address` decides they are hostnames, resolves them,
    and connects to 127.0.0.1 having concluded the target was public.
    """

    @pytest.mark.parametrize(
        ("spelling", "expected"),
        [
            ("2130706433", "127.0.0.1"),  # decimal
            ("0x7f000001", "127.0.0.1"),  # hex, whole
            ("0x7f.0x0.0x0.0x1", "127.0.0.1"),  # hex, per octet
            ("0177.0.0.1", "127.0.0.1"),  # octal, first octet
            ("0177.0000.0000.0001", "127.0.0.1"),  # octal throughout
            ("127.1", "127.0.0.1"),  # short form
            ("127.0.1", "127.0.0.1"),  # three-part form
            ("0x7f.1", "127.0.0.1"),  # mixed hex and short
            ("2852039166", "169.254.169.254"),  # the metadata address in decimal
            ("0xa9fea9fe", "169.254.169.254"),  # and in hex
            ("167772161", "10.0.0.1"),
            ("3232235777", "192.168.1.1"),
            ("0", "0.0.0.0"),
        ],
    )
    def test_it_folds_to_the_address_it_denotes(self, spelling: str, expected: str) -> None:
        assert parse_ip_literal(spelling) == ipaddress.ip_address(expected)

    @pytest.mark.parametrize(
        ("spelling", "reason"),
        [
            ("2130706433", DenyReason.loopback),
            ("0x7f000001", DenyReason.loopback),
            ("0177.0.0.1", DenyReason.loopback),
            ("127.1", DenyReason.loopback),
            ("2852039166", DenyReason.metadata),
            ("0xa9fea9fe", DenyReason.metadata),
            ("167772161", DenyReason.private),
            ("[::1]", DenyReason.loopback),
            ("[::ffff:127.0.0.1]", DenyReason.ipv4_mapped),
        ],
    )
    def test_the_encoded_form_is_then_refused(
        self, policy: EgressPolicy, spelling: str, reason: DenyReason
    ) -> None:
        address = parse_ip_literal(spelling)
        assert address is not None, f"{spelling} was not recognised as an address"
        assert policy.check_address(address).reason is reason

    @pytest.mark.parametrize(
        "not_an_address",
        [
            "example.com",
            "127.0.0.1.example.com",
            "1.2.3.4.5",
            "999.1.1.1",
            "0x1.0x2.0x3.0x4.0x5",
            "127.0.0.256",
            "0x",
            "",
            "..",
            "12a4",
            "0999",  # invalid octal
            "localhost",
        ],
    )
    def test_a_hostname_is_left_to_dns(self, not_an_address: str) -> None:
        """Over-eager parsing is its own bug: a name read as an address is a
        name the resolver never sees."""
        assert parse_ip_literal(not_an_address) is None


class TestTheAllowListCannotBeWidenedIntoABypass:
    """The escape hatch exists for offline fixtures. These are its walls.

    SPEC.md §12.1 requires fixture pages served locally so tests never touch a
    live malicious site, and a Docker bridge is RFC1918 — so *some* private
    space has to be reachable in dev. The design constraint is that this can
    only ever relax the one objection, and only for addresses actually inside a
    configured network.
    """

    @pytest.fixture
    def permissive(self) -> EgressPolicy:
        """The widest possible configuration: an operator writing 0.0.0.0/0."""
        return EgressPolicy(allow_networks=parse_networks("0.0.0.0/0,::/0"))

    @pytest.mark.parametrize(
        ("literal", "reason"),
        [
            ("127.0.0.1", DenyReason.loopback),
            ("169.254.169.254", DenyReason.metadata),
            ("169.254.1.1", DenyReason.link_local),
            ("0.0.0.0", DenyReason.unspecified),
            ("100.64.0.1", DenyReason.cgnat),
            ("224.0.0.1", DenyReason.multicast),
            ("240.0.0.1", DenyReason.reserved),
            ("255.255.255.255", DenyReason.broadcast),
            ("::1", DenyReason.loopback),
            ("fe80::1", DenyReason.link_local),
            ("fc00::1", DenyReason.unique_local),
            ("::ffff:10.0.0.1", DenyReason.ipv4_mapped),
            ("64:ff9b::7f00:1", DenyReason.nat64),
            ("2002:7f00:1::1", DenyReason.six_to_four),
            ("2001::1", DenyReason.teredo),
        ],
    )
    def test_even_a_zero_route_allow_list_does_not_reach_it(
        self, permissive: EgressPolicy, literal: str, reason: DenyReason
    ) -> None:
        verdict = permissive.check_address(ipaddress.ip_address(literal))
        assert verdict.denied, f"{literal} became reachable through the allow-list"
        assert verdict.reason is reason

    def test_it_does_relax_the_one_objection_it_is_for(self) -> None:
        fixtures = EgressPolicy(allow_networks=parse_networks("172.28.0.0/16"))
        assert fixtures.check_address(ipaddress.ip_address("172.28.0.5")).allowed

    def test_only_inside_the_configured_network(self) -> None:
        fixtures = EgressPolicy(allow_networks=parse_networks("172.28.0.0/16"))
        verdict = fixtures.check_address(ipaddress.ip_address("172.29.0.5"))
        assert verdict.denied
        assert verdict.reason is DenyReason.private

    def test_an_empty_configuration_allows_nothing_private(self) -> None:
        assert EgressPolicy().check_address(ipaddress.ip_address("172.28.0.5")).denied


class TestTheAnswerSetIsScreenedWhole:
    """SR-EGW-03, at the policy layer. See the resolution tests for the rest."""

    def test_one_private_answer_condemns_the_whole_set(self, policy: EgressPolicy) -> None:
        answers = [
            ipaddress.ip_address("93.184.216.34"),
            ipaddress.ip_address("127.0.0.1"),
        ]
        verdict = policy.check_addresses(answers)
        assert verdict.denied
        assert verdict.reason is DenyReason.loopback

    def test_order_does_not_change_the_outcome(self, policy: EgressPolicy) -> None:
        """Which record a resolver returns first is the attacker's choice."""
        answers = [
            ipaddress.ip_address("127.0.0.1"),
            ipaddress.ip_address("93.184.216.34"),
        ]
        assert policy.check_addresses(answers).denied

    def test_an_empty_answer_is_a_denial_not_an_allowance(self, policy: EgressPolicy) -> None:
        verdict = policy.check_addresses([])
        assert verdict.denied
        assert verdict.reason is DenyReason.unresolvable

    def test_an_all_public_set_passes(self, policy: EgressPolicy) -> None:
        answers = [
            ipaddress.ip_address("93.184.216.34"),
            ipaddress.ip_address("2606:4700:4700::1111"),
        ]
        assert policy.check_addresses(answers).allowed


class TestSchemeAndPort:
    @pytest.mark.parametrize("scheme", ["http", "https", "HTTP", "HTTPS"])
    def test_the_two_permitted_schemes(self, policy: EgressPolicy, scheme: str) -> None:
        assert policy.check_scheme(scheme).allowed

    @pytest.mark.parametrize(
        "scheme",
        ["file", "gopher", "ftp", "data", "javascript", "ws", "wss", "dict", "ldap", "sftp"],
    )
    def test_everything_else_is_refused(self, policy: EgressPolicy, scheme: str) -> None:
        verdict = policy.check_scheme(scheme)
        assert verdict.denied
        assert verdict.reason is DenyReason.scheme_not_allowed

    @pytest.mark.parametrize("port", [80, 443, 8080, 8443])
    def test_the_default_ports(self, policy: EgressPolicy, port: int) -> None:
        assert policy.check_port(port).allowed

    @pytest.mark.parametrize("port", [22, 25, 3306, 5432, 6379, 9200, 11211, 3389])
    def test_the_service_ports_are_not_a_scanning_surface(
        self, policy: EgressPolicy, port: int
    ) -> None:
        verdict = policy.check_port(port)
        assert verdict.denied
        assert verdict.reason is DenyReason.port_not_allowed


class TestTheSettingsParsers:
    def test_networks_round_trip(self) -> None:
        assert parse_networks("10.0.0.0/8, 172.28.0.0/16") == (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.28.0.0/16"),
        )

    def test_an_empty_string_is_no_networks_rather_than_an_error(self) -> None:
        assert parse_networks("") == ()
        assert parse_networks("  ,  ") == ()

    def test_a_host_bit_is_tolerated(self) -> None:
        """`172.28.0.5/16` is what an operator types. Refusing it would send
        them to `strict=False` somewhere less visible."""
        assert parse_networks("172.28.0.5/16") == (ipaddress.ip_network("172.28.0.0/16"),)

    @pytest.mark.parametrize("bad", ["not-a-cidr", "10.0.0.0/33", "999.0.0.0/8"])
    def test_an_unparseable_network_raises(self, bad: str) -> None:
        with pytest.raises(ValueError):
            parse_networks(bad)

    def test_ports_round_trip(self) -> None:
        assert parse_ports("80, 443,8080") == (80, 443, 8080)

    @pytest.mark.parametrize("bad", ["0", "65536", "-1", "http"])
    def test_an_impossible_port_raises(self, bad: str) -> None:
        with pytest.raises(ValueError):
            parse_ports(bad)
