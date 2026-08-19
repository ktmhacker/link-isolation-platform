"""Rate limits and the global detonation concurrency cap — SR-API-06, SR-API-07.

Three separate controls that are often collapsed into one and should not be:

**Rate limits** bound how fast a *principal* may submit. They exist per user,
per device and per tenant because those are three different abuses. A
compromised account floods as one user. A compromised endpoint agent floods as
one device across every user who logs into it. A misconfigured integration
floods as the whole tenant while staying under both of the others. A limiter
that checks only the narrowest scope is a limiter an attacker widens.

The concurrency cap and queue-depth backpressure are the other two controls and
they live in :mod:`ilip.intake.queue`, because both are questions about the
queue's own state rather than about the caller.

**The algorithm is a sliding-window counter**, not a fixed window. A fixed
window lets a caller send its whole allowance in the last second of one window
and again in the first second of the next — twice the configured rate, through
a limiter reporting compliance. The sliding form weights the previous window by
how much of it is still in view. It is an approximation (it assumes the previous
window's requests were spread evenly through it) and it is deliberate: the exact
form is a sorted set of timestamps per key, which costs memory proportional to
the traffic being limited, on the path being flooded.

**Denied requests do not consume budget.** The check happens before the
increment, so a client that keeps hammering while blocked does not extend its
own block indefinitely — its ``Retry-After`` stays truthful. The alternative
punishes a badly-written retry loop more than an attacker, who simply waits.
"""

from __future__ import annotations

import enum
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Protocol

__all__ = [
    "CounterStore",
    "InMemoryCounterStore",
    "LimitDecision",
    "LimitScope",
    "RateLimit",
    "RateLimiter",
]


class LimitScope(enum.StrEnum):
    """Which axis a limit applies to. Reported on the 429 so a client can tell
    "you personally are too fast" from "your whole organisation is"."""

    user = "user"
    device = "device"
    tenant = "tenant"


@dataclass(frozen=True, slots=True)
class RateLimit:
    """A budget: ``limit`` requests per ``window_seconds``."""

    limit: int
    window_seconds: int

    def __post_init__(self) -> None:
        if self.limit < 1:
            raise ValueError("a rate limit of zero is a disabled endpoint, not a limit")
        if self.window_seconds < 1:
            raise ValueError("rate-limit windows are whole seconds and at least one")


@dataclass(frozen=True, slots=True)
class LimitDecision:
    """The answer, and everything needed to build an honest 429."""

    allowed: bool
    scope: LimitScope | None = None
    limit: int | None = None
    remaining: int | None = None
    retry_after_seconds: int | None = None


class CounterStore(Protocol):
    """Per-window counters. Redis in a deployment, a dict in the unit suite."""

    async def window_counts(
        self, key: str, *, window_seconds: int, now: float
    ) -> tuple[int, int]:
        """``(previous window count, current window count)`` for ``key``."""

    async def increment(self, key: str, *, window_seconds: int, now: float) -> None:
        """Count one request in the current window, expiring after two of them."""


class RateLimiter:
    """Applies a set of scoped limits, narrowest first."""

    def __init__(self, counters: CounterStore, limits: dict[LimitScope, RateLimit]) -> None:
        self._counters = counters
        self._limits = limits

    async def check(self, keys: dict[LimitScope, str], *, now: float) -> LimitDecision:
        """Evaluate every configured scope and charge one request if all pass.

        Scopes are evaluated in a fixed order — user, then device, then tenant —
        so that the reported scope is the narrowest one that was breached. A
        client told "tenant limit" when it is personally the problem will keep
        retrying and blame the platform.
        """
        breached: list[tuple[LimitScope, RateLimit, float]] = []
        for scope in (LimitScope.user, LimitScope.device, LimitScope.tenant):
            limit = self._limits.get(scope)
            key = keys.get(scope)
            if limit is None or key is None:
                continue
            estimate = await self._estimate(scope, key, limit, now=now)
            if estimate >= limit.limit:
                breached.append((scope, limit, estimate))

        if breached:
            scope, limit, estimate = breached[0]
            return LimitDecision(
                allowed=False,
                scope=scope,
                limit=limit.limit,
                remaining=0,
                retry_after_seconds=_retry_after(limit, now=now),
            )

        # Charged only once every scope has passed. Incrementing as we went
        # would charge the tenant for a request the user's own limit refused.
        remaining: int | None = None
        for scope in (LimitScope.user, LimitScope.device, LimitScope.tenant):
            limit = self._limits.get(scope)
            key = keys.get(scope)
            if limit is None or key is None:
                continue
            await self._counters.increment(
                _key(scope, key), window_seconds=limit.window_seconds, now=now
            )
            headroom = limit.limit - int(await self._estimate(scope, key, limit, now=now))
            remaining = headroom if remaining is None else min(remaining, headroom)

        return LimitDecision(allowed=True, remaining=max(remaining or 0, 0))

    async def _estimate(
        self, scope: LimitScope, key: str, limit: RateLimit, *, now: float
    ) -> float:
        previous, current = await self._counters.window_counts(
            _key(scope, key), window_seconds=limit.window_seconds, now=now
        )
        elapsed = now % limit.window_seconds
        overlap = (limit.window_seconds - elapsed) / limit.window_seconds
        return previous * overlap + current


def _key(scope: LimitScope, value: str) -> str:
    """Namespaced so a user id can never collide with a device id."""
    return f"ilip:rl:{scope.value}:{value}"


def _retry_after(limit: RateLimit, *, now: float) -> int:
    """Seconds until the window has moved enough to admit another request.

    The remainder of the current window, and never zero: a ``Retry-After: 0``
    invites an immediate retry that is certain to be refused again.
    """
    remaining = limit.window_seconds - (now % limit.window_seconds)
    return max(1, math.ceil(remaining))


class InMemoryCounterStore:
    """Single-process counters.

    Correct for the unit suite and for a one-replica dev stack, and wrong for
    anything else — with two API replicas each enforces its own half of the
    limit, so the effective rate is double the configured one. The application
    refuses to use this outside dev/test; see ``ilip.api.app``.
    """

    def __init__(self) -> None:
        self._counts: defaultdict[tuple[str, int], int] = defaultdict(int)

    async def window_counts(
        self, key: str, *, window_seconds: int, now: float
    ) -> tuple[int, int]:
        current_window = int(now // window_seconds)
        return (
            self._counts.get((key, current_window - 1), 0),
            self._counts.get((key, current_window), 0),
        )

    async def increment(self, key: str, *, window_seconds: int, now: float) -> None:
        current_window = int(now // window_seconds)
        self._counts[(key, current_window)] += 1
        # Drop windows that can no longer influence an estimate. Without this a
        # long-lived dev process grows one entry per key per window, forever.
        stale = [
            entry for entry in self._counts if entry[0] == key and entry[1] < current_window - 1
        ]
        for entry in stale:
            del self._counts[entry]
