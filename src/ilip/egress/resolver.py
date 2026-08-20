"""Gateway-side DNS resolution and address pinning — SR-EGW-03, SR-EGW-04.

The rule this module exists to enforce is short: **resolve once, screen the whole
answer, and then connect to the address that was screened.** Every DNS-rebinding
attack is a violation of the last clause. The classic shape is a record with
TTL 0 that answers ``93.184.216.34`` when the filter asks and ``127.0.0.1`` when
the socket asks, and no amount of care in the filter helps if the socket is
allowed to ask a second time.

So :class:`ScreenedTarget` carries addresses, not a hostname, and the connect
path in :mod:`ilip.egress.proxy` takes a :class:`ScreenedTarget`. It is not
possible to hand it a name. That is the point — the property is structural rather
than a rule somebody has to remember, in the same way that
:class:`ilip.db.repositories.Repositories` makes the tenant filter structural.

The hostname is still carried, because it is needed for the ``Host`` header and
for TLS SNI: connecting to a pinned address and then telling the server a
different name is how virtual hosting works, and how the gateway avoids being
fooled by a certificate for the IP.

**A resolver that fails is a denial, not an exception to be interpreted.**
``NXDOMAIN``, a timeout, and a server failure all become
:class:`DenyReason.unresolvable`, because the gateway has nothing to connect to
in any of those cases and the difference matters to an operator reading the log,
not to the decision.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from ilip.core.addresses import IpAddress, parse_ip_literal
from ilip.egress.policy import DenyReason, EgressPolicy, PolicyVerdict

__all__ = [
    "EgressDenied",
    "Resolver",
    "ScreenedTarget",
    "StaticResolver",
    "SystemResolver",
    "screen_target",
]


class EgressDenied(Exception):
    """A target was refused by policy.

    Carries the machine-readable reason and, when the objection was to a
    specific address, that address. Both go into the connection log; only the
    reason goes back to the caller.
    """

    def __init__(
        self,
        reason: DenyReason,
        *,
        address: IpAddress | None = None,
        host: str | None = None,
    ) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.address = address
        self.host = host

    @classmethod
    def from_verdict(cls, verdict: PolicyVerdict, *, host: str | None = None) -> EgressDenied:
        assert verdict.reason is not None
        return cls(verdict.reason, address=verdict.address, host=host)


@dataclass(frozen=True, slots=True)
class ScreenedTarget:
    """A destination that has already passed policy, expressed as addresses.

    There is no ``host``-only constructor and no ``resolve()`` method. Anything
    holding one of these has, by construction, screened every address it is about
    to connect to.
    """

    host: str
    port: int
    #: Every address the resolver returned. All of them passed policy — see
    #: :meth:`EgressPolicy.check_addresses` for why a partial pass is a failure.
    addresses: tuple[IpAddress, ...]
    scheme: str

    @property
    def pinned(self) -> IpAddress:
        """The address a connection is made to. The others are fallbacks for a
        connection *refused*, never for a policy re-check."""
        return self.addresses[0]

    def connect_targets(self) -> tuple[IpAddress, ...]:
        return self.addresses


class Resolver(Protocol):
    """Name resolution, isolated so tests can be deterministic.

    Rebinding is a timing bug, and a test that depends on real DNS timing is a
    test that passes on a fast day. :class:`StaticResolver` makes the flip
    happen exactly when the test says it does.
    """

    async def resolve(self, host: str, port: int) -> tuple[IpAddress, ...]: ...


class SystemResolver:
    """``getaddrinfo`` on the event loop's executor.

    The gateway resolves; nothing downstream of it does. In Stage 1 that is the
    container's own resolver, which reaches the Docker embedded DNS and then the
    host's upstream. A dedicated recursive resolver on the egress network is a
    later addition, and would change where the answers come from without
    changing anything in this file: the policy is applied to the answer either
    way.
    """

    __slots__ = ("_family",)

    def __init__(self, *, family: int = socket.AF_UNSPEC) -> None:
        self._family = family

    async def resolve(self, host: str, port: int) -> tuple[IpAddress, ...]:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                host, port, family=self._family, type=socket.SOCK_STREAM
            )
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise EgressDenied(DenyReason.unresolvable, host=host) from exc

        addresses: list[IpAddress] = []
        for info in infos:
            address = _as_literal(str(info[4][0]))
            if address is not None and address not in addresses:
                addresses.append(address)
        if not addresses:
            raise EgressDenied(DenyReason.unresolvable, host=host)
        return tuple(addresses)


class StaticResolver:
    """A resolver driven by a table, optionally changing its answer per call.

    ``answers`` maps a hostname to either one answer set, or a sequence of answer
    sets consumed one per call — the second form is how a TTL-0 rebinding flip is
    expressed in a test without a DNS server or a sleep.
    """

    __slots__ = ("_answers", "_calls")

    def __init__(self, answers: dict[str, Sequence[str] | Sequence[Sequence[str]]]) -> None:
        self._answers = answers
        self._calls: dict[str, int] = {}

    @property
    def calls(self) -> dict[str, int]:
        """How many times each name was asked. A pinned connection asks once."""
        return dict(self._calls)

    async def resolve(self, host: str, port: int) -> tuple[IpAddress, ...]:
        del port
        if host not in self._answers:
            raise EgressDenied(DenyReason.unresolvable, host=host)
        index = self._calls.get(host, 0)
        self._calls[host] = index + 1

        configured = self._answers[host]
        if not configured:
            raise EgressDenied(DenyReason.unresolvable, host=host)
        if isinstance(configured[0], str):
            answer: Sequence[str] = configured  # type: ignore[assignment]
        else:
            rounds: Sequence[Sequence[str]] = configured
            answer = rounds[min(index, len(rounds) - 1)]
        if not answer:
            raise EgressDenied(DenyReason.unresolvable, host=host)
        return tuple(ipaddress.ip_address(item) for item in answer)


async def screen_target(
    *,
    resolver: Resolver,
    policy: EgressPolicy,
    scheme: str,
    host: str,
    port: int,
) -> ScreenedTarget:
    """Resolve one host and return a pinned target, or raise :class:`EgressDenied`.

    The order is scheme, then port, then addresses. Cheapest and most certain
    first: a ``gopher://`` target is refused without a DNS lookup, so a redirect
    to an unroutable scheme cannot be used to make the gateway resolve names on
    the attacker's behalf.
    """
    scheme_verdict = policy.check_scheme(scheme)
    if scheme_verdict.denied:
        raise EgressDenied.from_verdict(scheme_verdict, host=host)

    port_verdict = policy.check_port(port)
    if port_verdict.denied:
        raise EgressDenied.from_verdict(port_verdict, host=host)

    # A literal address is not resolved: there is nothing to resolve, and running
    # it through getaddrinfo would only add a way for the answer to differ from
    # the input.
    literal = _as_literal(host)
    addresses = (literal,) if literal is not None else await resolver.resolve(host, port)

    verdict = policy.check_addresses(addresses)
    if verdict.denied:
        raise EgressDenied.from_verdict(verdict, host=host)

    return ScreenedTarget(host=host, port=port, addresses=addresses, scheme=scheme.lower())


def _as_literal(host: str) -> IpAddress | None:
    """Whether this host *is* an address, in any spelling a browser accepts.

    Recognising `2130706433` here rather than handing it to `getaddrinfo` is the
    difference between denying it as `loopback` and resolving it — the C library
    accepts the integer form, so passing it through would produce a connection to
    127.0.0.1 that policy never saw an address for.
    """
    return parse_ip_literal(host)
