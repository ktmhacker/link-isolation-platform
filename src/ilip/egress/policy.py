"""IP-range policy for the egress gateway — SR-EGW-02.

This module answers one question: *may a connection be made to this address?*
It is deliberately the narrowest possible component. It takes an
:class:`ipaddress` object and returns a verdict. It does not resolve names, open
sockets, or know what a URL is, because the single most common way an SSRF
filter fails is by deciding on a *hostname* something that is only true of an
*address* — and by the time the address is known, the decision has already been
made somewhere else.

**Every check is on the resolved address.** ``localtest.me`` resolves to
127.0.0.1 and is a perfectly ordinary hostname. ``0x7f000001`` is a perfectly
ordinary integer. A blocklist of names or spellings loses to both; a blocklist of
addresses loses to neither, because a packet has to carry a real address to go
anywhere.

**Denial is the default and the ranges are a deny-list of what must never be
reached, not an allow-list of what may.** That ordering is deliberate: the
platform's job is to fetch arbitrary internet URLs, so an allow-list of routable
space would be an allow-list of the internet, which is not a control. What *is*
enumerable is the set of addresses that are meaningful only inside a network —
and those are the ones an attacker submits a URL for.

**Embedded and translated forms are denied outright.** ``::ffff:8.8.8.8`` is a
reachable public host and is refused anyway, along with NAT64, Teredo and 6to4.
The reasoning is that a v4 host is reached by its v4 address; the mapped form
buys nothing legitimate here, and every one of these encodings exists precisely
so that one layer sees an IPv6 address while another sees an IPv4 one. Refusing
the shape is cheaper than being right about which layer wins.

**The allow-list escape hatch is for offline fixtures and is refused in
production.** SPEC.md §12.1 requires seeded fixture pages that reproduce
phishing behaviour offline, so tests never depend on live malicious sites —
and those fixtures live on a Docker bridge, which is RFC1918. ``allow_networks``
exists for exactly that, and is narrow in two directions at once: an address must
be inside a configured network *and* its only objection must be that it is
private. Loopback, link-local, the metadata address, multicast, and every
embedded form stay denied even if the operator writes ``0.0.0.0/0``. The
production validator in :mod:`ilip.core.config` refuses a non-empty value
outright.
"""

from __future__ import annotations

import enum
import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from ilip.core.addresses import IpAddress

__all__ = [
    "ALLOWED_EGRESS_SCHEMES",
    "DEFAULT_ALLOWED_PORTS",
    "DenyReason",
    "EgressPolicy",
    "PolicyVerdict",
    "parse_networks",
    "parse_ports",
]

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

#: The gateway's scheme allowlist. Identical in content to
#: :data:`ilip.intake.urls.ALLOWED_SCHEMES` and deliberately re-stated rather
#: than imported: intake screens what a *submitter* may send, the gateway screens
#: what a *redirect* may reach, and the day one of them needs to change is not
#: the day both should.
ALLOWED_EGRESS_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})

#: Ports the gateway will open. Not required by SR-EGW-02, which is about
#: addresses — this is the neighbouring control that stops the gateway being a
#: port scanner for public hosts. The private ranges are already gone by the time
#: a port is considered, so what this actually prevents is the detonation zone
#: using ILIP's egress address to probe :22 and :3389 across the internet.
DEFAULT_ALLOWED_PORTS: Final[tuple[int, ...]] = (80, 443, 8080, 8443)


class DenyReason(enum.StrEnum):
    """Why a target was refused.

    Specific enough to be actionable in the connection log and on the verdict
    (SPEC.md §5.1 records ``ssrf_target_internal_range`` as terminal evidence),
    and free of attacker-controlled text so that the log stays a log rather than
    a replay of the input.
    """

    loopback = "loopback"
    private = "private"
    link_local = "link_local"
    unique_local = "unique_local"
    cgnat = "cgnat"
    metadata = "cloud_metadata"
    multicast = "multicast"
    unspecified = "unspecified"
    broadcast = "broadcast"
    reserved = "reserved"
    documentation = "documentation"
    benchmarking = "benchmarking"
    ipv4_mapped = "ipv4_mapped"
    nat64 = "nat64"
    teredo = "teredo"
    six_to_four = "six_to_four"

    scheme_not_allowed = "scheme_not_allowed"
    port_not_allowed = "port_not_allowed"
    unresolvable = "unresolvable"
    no_allowed_address = "no_allowed_address"


#: Cloud metadata endpoints, matched exactly and checked before the ranges they
#: sit inside so the log says "cloud_metadata" rather than "link_local". These
#: are the single highest-value SSRF target in existence: reaching one returns
#: role credentials for the host the request came from.
_METADATA_ADDRESSES: Final[frozenset[IpAddress]] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS, Azure, GCP, DigitalOcean
        ipaddress.ip_address("169.254.170.2"),  # AWS ECS task metadata
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud
        ipaddress.ip_address("192.0.0.192"),  # Oracle Cloud
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDSv6
    }
)

#: Ordered because the first match wins and some of these nest. Narrow before
#: wide: ``169.254.169.254`` is handled above, ``169.254.0.0/16`` here.
_BLOCKED_V4: Final[tuple[tuple[IpNetwork, DenyReason], ...]] = (
    (ipaddress.ip_network("0.0.0.0/8"), DenyReason.unspecified),
    (ipaddress.ip_network("127.0.0.0/8"), DenyReason.loopback),
    (ipaddress.ip_network("10.0.0.0/8"), DenyReason.private),
    (ipaddress.ip_network("172.16.0.0/12"), DenyReason.private),
    (ipaddress.ip_network("192.168.0.0/16"), DenyReason.private),
    (ipaddress.ip_network("169.254.0.0/16"), DenyReason.link_local),
    (ipaddress.ip_network("100.64.0.0/10"), DenyReason.cgnat),
    (ipaddress.ip_network("192.0.0.0/24"), DenyReason.reserved),
    (ipaddress.ip_network("192.0.2.0/24"), DenyReason.documentation),
    (ipaddress.ip_network("198.51.100.0/24"), DenyReason.documentation),
    (ipaddress.ip_network("203.0.113.0/24"), DenyReason.documentation),
    (ipaddress.ip_network("198.18.0.0/15"), DenyReason.benchmarking),
    (ipaddress.ip_network("192.88.99.0/24"), DenyReason.reserved),
    (ipaddress.ip_network("224.0.0.0/4"), DenyReason.multicast),
    (ipaddress.ip_network("255.255.255.255/32"), DenyReason.broadcast),
    (ipaddress.ip_network("240.0.0.0/4"), DenyReason.reserved),
)

_BLOCKED_V6: Final[tuple[tuple[IpNetwork, DenyReason], ...]] = (
    (ipaddress.ip_network("::/128"), DenyReason.unspecified),
    (ipaddress.ip_network("::1/128"), DenyReason.loopback),
    (ipaddress.ip_network("::ffff:0:0/96"), DenyReason.ipv4_mapped),
    (ipaddress.ip_network("64:ff9b::/96"), DenyReason.nat64),
    (ipaddress.ip_network("64:ff9b:1::/48"), DenyReason.nat64),
    (ipaddress.ip_network("2001::/32"), DenyReason.teredo),
    (ipaddress.ip_network("2002::/16"), DenyReason.six_to_four),
    (ipaddress.ip_network("100::/64"), DenyReason.reserved),
    (ipaddress.ip_network("2001:db8::/32"), DenyReason.documentation),
    (ipaddress.ip_network("2001:20::/28"), DenyReason.reserved),
    (ipaddress.ip_network("2001:10::/28"), DenyReason.reserved),
    (ipaddress.ip_network("fc00::/7"), DenyReason.unique_local),
    (ipaddress.ip_network("fe80::/10"), DenyReason.link_local),
    (ipaddress.ip_network("ff00::/8"), DenyReason.multicast),
    # The deprecated IPv4-compatible form, `::a.b.c.d`. Last, because `::/96`
    # would otherwise swallow `::` and `::1` above.
    (ipaddress.ip_network("::/96"), DenyReason.ipv4_mapped),
)

#: The only objection ``allow_networks`` may overrule. An operator pointing the
#: gateway at a fixture site on a Docker bridge is overriding "this is RFC1918",
#: and nothing else — see the module docstring.
_OVERRIDABLE: Final[frozenset[DenyReason]] = frozenset({DenyReason.private})


@dataclass(frozen=True, slots=True)
class PolicyVerdict:
    """The decision, and — when it is a denial — the address that caused it."""

    allowed: bool
    reason: DenyReason | None = None
    address: IpAddress | None = None

    @property
    def denied(self) -> bool:
        return not self.allowed


_ALLOW: Final[PolicyVerdict] = PolicyVerdict(allowed=True)


class EgressPolicy:
    """Scheme, port and address policy for one gateway.

    Constructed once at gateway start-up from settings, then consulted on every
    hop of every request. It holds no state and makes no I/O calls, which is what
    makes it safe to consult from the connection path.
    """

    __slots__ = ("_allow_networks", "_allowed_ports", "_allowed_schemes")

    def __init__(
        self,
        *,
        allow_networks: Iterable[IpNetwork] = (),
        allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
        allowed_schemes: Iterable[str] = ALLOWED_EGRESS_SCHEMES,
    ) -> None:
        self._allow_networks: tuple[IpNetwork, ...] = tuple(allow_networks)
        self._allowed_ports: frozenset[int] = frozenset(allowed_ports)
        self._allowed_schemes: frozenset[str] = frozenset(s.lower() for s in allowed_schemes)

    @property
    def allow_networks(self) -> tuple[IpNetwork, ...]:
        return self._allow_networks

    @property
    def allowed_ports(self) -> frozenset[int]:
        return self._allowed_ports

    @property
    def allowed_schemes(self) -> frozenset[str]:
        return self._allowed_schemes

    # -- individual checks ---------------------------------------------------

    def check_scheme(self, scheme: str) -> PolicyVerdict:
        """SR-EGW-05's second clause. ``file:``, ``gopher:``, ``ftp:`` and the
        rest are refused here as well as at intake, because a redirect never
        passed through intake."""
        if scheme.lower() in self._allowed_schemes:
            return _ALLOW
        return PolicyVerdict(allowed=False, reason=DenyReason.scheme_not_allowed)

    def check_port(self, port: int) -> PolicyVerdict:
        if port in self._allowed_ports:
            return _ALLOW
        return PolicyVerdict(allowed=False, reason=DenyReason.port_not_allowed)

    def check_address(self, address: IpAddress) -> PolicyVerdict:
        """The whole of SR-EGW-02, for one address."""
        if address in _METADATA_ADDRESSES:
            return PolicyVerdict(False, DenyReason.metadata, address)

        table = _BLOCKED_V4 if address.version == 4 else _BLOCKED_V6
        for network, reason in table:
            if address in network:
                if reason in _OVERRIDABLE and self._is_explicitly_allowed(address):
                    return PolicyVerdict(allowed=True, address=address)
                return PolicyVerdict(False, reason, address)

        # Anything the ranges above did not name is routable public space, which
        # is the gateway's entire purpose.
        return PolicyVerdict(allowed=True, address=address)

    def check_addresses(self, addresses: Sequence[IpAddress]) -> PolicyVerdict:
        """SR-EGW-03: **every** answer, not the one that happens to be first.

        A hostname with one public and one private A record is a rebinding
        attack wearing a DNS answer, and which record a resolver hands back is
        not something the gateway controls. So the host is refused unless the
        whole answer set is allowed. The alternative — connect to a permitted
        answer and ignore the rest — leaves the outcome to resolver ordering,
        which the attacker configures.
        """
        if not addresses:
            return PolicyVerdict(allowed=False, reason=DenyReason.unresolvable)
        for address in addresses:
            verdict = self.check_address(address)
            if verdict.denied:
                return verdict
        return PolicyVerdict(allowed=True, address=addresses[0])

    # -- internals -----------------------------------------------------------

    def _is_explicitly_allowed(self, address: IpAddress) -> bool:
        return any(address in network for network in self._allow_networks)


def parse_networks(raw: str) -> tuple[IpNetwork, ...]:
    """Parse the comma-separated ``ILIP_EGRESS_ALLOW_NETWORKS`` form.

    Raises :class:`ValueError` on anything unparseable. Called from settings
    validation so a typo in a security-relevant list fails at boot rather than
    silently allowing nothing — a misspelt allow-list that quietly evaluates to
    empty is a fixture suite that fails confusingly, but a misspelt one that
    quietly evaluates to *everything* would be worse, and neither is acceptable.
    """
    networks: list[IpNetwork] = []
    for item in (part.strip() for part in raw.split(",")):
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return tuple(networks)


def parse_ports(raw: str) -> tuple[int, ...]:
    ports: list[int] = []
    for item in (part.strip() for part in raw.split(",")):
        if not item:
            continue
        port = int(item)
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        ports.append(port)
    return tuple(ports)
