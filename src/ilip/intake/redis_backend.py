"""Redis-backed counters, slots and the job stream.

The algorithms live in :mod:`ilip.intake.limits` and :mod:`ilip.intake.queue`;
this module is only how they are made to hold across API replicas. That split is
deliberate — the limiter's correctness is unit-tested against a dictionary, and
what is tested here is the part a dictionary cannot answer: atomicity between
processes.

**Failures raise rather than degrade.** A limiter that cannot reach Redis does
not know whether the caller is inside its budget, and the safe answer to "I
cannot tell" on an abuse control is no. :class:`ilip.intake.queue.QueueUnavailable`
propagates to a 503; it is not swallowed into an allow.
"""

from __future__ import annotations

from typing import Any

from ilip.core.config import Settings
from ilip.core.logging import get_logger
from ilip.intake.queue import Job, QueueUnavailable, encode_job

__all__ = [
    "RedisCounterStore",
    "RedisStreamQueue",
    "build_redis_client",
]

_log = get_logger(__name__)


def build_redis_client(settings: Settings) -> Any | None:
    """The shared client, or ``None`` when Redis is not configured."""
    url = settings.redis_url
    if url is None or not url.get_secret_value().strip():
        return None
    from redis.asyncio import Redis

    return Redis.from_url(
        url.get_secret_value(),
        decode_responses=True,
        socket_timeout=settings.redis_timeout_seconds,
        socket_connect_timeout=settings.redis_timeout_seconds,
        health_check_interval=30,
    )


class RedisCounterStore:
    """Sliding-window counters as two integer keys per window."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def window_counts(
        self, key: str, *, window_seconds: int, now: float
    ) -> tuple[int, int]:
        window = int(now // window_seconds)
        values = await self._client.mget(f"{key}:{window - 1}", f"{key}:{window}")
        return _as_int(values[0]), _as_int(values[1])

    async def increment(self, key: str, *, window_seconds: int, now: float) -> None:
        window = int(now // window_seconds)
        counter = f"{key}:{window}"
        pipeline = self._client.pipeline(transaction=True)
        pipeline.incr(counter)
        # Two windows, because the estimate reads the previous one. Set on every
        # increment rather than only on creation: an EXPIRE that failed once
        # would otherwise leave a key that never dies.
        pipeline.expire(counter, window_seconds * 2)
        await pipeline.execute()


class RedisStreamQueue:
    """Redis Streams with a consumer group, per SPEC.md §4 (Q-1)."""

    def __init__(self, client: Any, *, stream: str, group: str) -> None:
        self._client = client
        self._stream = stream
        self._group = group

    async def enqueue(self, job: Job) -> str:
        try:
            message_id = await self._client.xadd(self._stream, encode_job(job))
        except Exception as exc:
            # The exception text can carry the connection URL, password included.
            _log.warning("job_enqueue_failed", error_type=type(exc).__name__)
            raise QueueUnavailable("could not enqueue the job") from exc
        return str(message_id)

    async def in_flight(self) -> int:
        """Entries leased to a consumer and not yet acknowledged.

        ``XPENDING`` on the consumer group. Once the supervisor exists this is
        the number of detonations actually running; before it exists it is
        zero, which is the truth.
        """
        try:
            summary = await self._client.xpending(self._stream, self._group)
        except Exception as exc:
            if _is_missing(exc):
                return 0
            _log.warning("queue_pending_unavailable", error_type=type(exc).__name__)
            raise QueueUnavailable("could not read the in-flight count") from exc
        if summary is None:
            return 0
        return _as_int(summary.get("pending") if isinstance(summary, dict) else summary[0])

    async def depth(self) -> int:
        """Backlog: delivered-but-unacked, plus never-delivered.

        Not ``XLEN``. A stream keeps entries after they are acknowledged, so its
        length is the total work ever submitted — a number that only grows, and
        which would put the platform into permanent backpressure within a day.
        Trimming the acknowledged prefix is the supervisor's job (M5); the depth
        that matters for backpressure is what is still owed.
        """
        try:
            groups = await self._client.xinfo_groups(self._stream)
        except Exception as exc:
            if _is_missing(exc):
                # The stream does not exist yet, so nothing is owed.
                return 0
            _log.warning("queue_depth_unavailable", error_type=type(exc).__name__)
            raise QueueUnavailable("could not read the queue depth") from exc

        for group in groups:
            if group.get("name") == self._group:
                # `lag` is None while Redis cannot compute it (after a trim that
                # removed entries the group had not read). Falling back to the
                # whole stream length is the conservative direction: it can
                # apply backpressure early, never late.
                lag = group.get("lag")
                pending = _as_int(group.get("pending"))
                if lag is None:
                    return _as_int(await self._client.xlen(self._stream))
                return _as_int(lag) + pending

        # No consumer group means no supervisor is running. Everything written
        # is owed to a consumer that has not arrived.
        return _as_int(await self._client.xlen(self._stream))


def _is_missing(exc: Exception) -> bool:
    """Whether Redis is reporting an absent stream or group rather than a fault.

    Matched on the message because redis-py raises a plain ``ResponseError`` for
    both, and treating "nothing has been submitted yet" as an outage would put a
    freshly deployed stack into permanent 503.
    """
    message = str(exc).lower()
    return "no such key" in message or "nogroup" in message


def _as_int(value: object) -> int:
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    return int(str(value))
