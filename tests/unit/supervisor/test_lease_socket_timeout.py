"""The blocking lease must outlive its own socket deadline.

Not a requirement with an SR-* number, and worth a file anyway: it is the defect
that made the supervisor crash-loop against a healthy Redis, and it is invisible
to every test that drives a fake queue.

The shape of it. ``build_redis_client`` sets ``socket_timeout`` from
``ILIP_REDIS_TIMEOUT_SECONDS`` — short on purpose, because an abuse control that
cannot reach Redis has to fail fast. A blocking ``XREADGROUP`` inverts that: the
server holds the connection open for the whole block duration and sends nothing
until it has news. So a socket timeout equal to the block duration is a read
that times out *by construction*, on every idle poll. The default block was
2000 ms and the default socket timeout 2.0 s, which is not a race that is
usually lost — it is one that can never be won.

What makes it worth pinning rather than just fixing: both numbers are defaults
that look reasonable in isolation, live in different modules, and only interact
when the queue is idle. That is the failure that reaches production, because the
queue is busy in every test that has a job in it.
"""

from __future__ import annotations

import pytest

from ilip.core.config import Settings
from ilip.intake.redis_backend import lease_socket_timeout
from ilip.supervisor.__main__ import _LEASE_BLOCK_MS

pytestmark = pytest.mark.security


def settings_with(timeout: float) -> Settings:
    return Settings(redis_timeout_seconds=timeout, _env_file=None)  # type: ignore[call-arg]


class TestTheSocketDeadlineOutlivesTheBlock:
    def test_the_shipped_defaults_do_not_collide(self) -> None:
        """The exact case that crash-looped: 2000 ms of blocking against a
        2.0 s socket timeout."""
        settings = settings_with(2.0)
        assert lease_socket_timeout(settings, _LEASE_BLOCK_MS) > _LEASE_BLOCK_MS / 1000.0

    @pytest.mark.parametrize("redis_timeout", [0.5, 1.0, 2.0, 5.0, 30.0])
    def test_headroom_holds_across_the_configurable_range(self, redis_timeout: float) -> None:
        """`redis_timeout_seconds` is operator-settable, so the relationship has
        to hold for every value the field admits — not just the default."""
        settings = settings_with(redis_timeout)
        derived = lease_socket_timeout(settings, _LEASE_BLOCK_MS)
        assert derived > _LEASE_BLOCK_MS / 1000.0

    @pytest.mark.parametrize("block_ms", [0, 1, 500, 2000, 10_000, 60_000])
    def test_headroom_holds_across_block_durations(self, block_ms: int) -> None:
        settings = settings_with(2.0)
        assert lease_socket_timeout(settings, block_ms) > block_ms / 1000.0

    def test_the_headroom_is_the_ordinary_timeout(self) -> None:
        """Derived, not configured. Two numbers that must relate to each other
        should not be two knobs an operator can set independently — which is
        exactly how they came to collide in the first place."""
        settings = settings_with(2.0)
        assert lease_socket_timeout(settings, 2000) == pytest.approx(4.0)


class TestTheSupervisorUsesIt:
    def test_the_lease_block_is_a_module_constant_not_a_literal(self) -> None:
        """So the test above and the code under test cannot drift apart."""
        assert isinstance(_LEASE_BLOCK_MS, int)
        assert _LEASE_BLOCK_MS > 0

    def test_build_redis_client_accepts_the_override(self) -> None:
        """Without the keyword the supervisor has no way to ask for a longer
        deadline, and the only fix left is to shorten the block — which trades a
        crash-loop for a busy-poll."""
        import inspect

        from ilip.intake.redis_backend import build_redis_client

        parameters = inspect.signature(build_redis_client).parameters
        assert "socket_timeout" in parameters
        assert parameters["socket_timeout"].kind is inspect.Parameter.KEYWORD_ONLY

    def test_the_default_client_is_unchanged(self) -> None:
        """The override must not have quietly lengthened the timeout for the
        abuse controls, whose requirement is the opposite one."""
        import inspect

        from ilip.intake.redis_backend import build_redis_client

        assert (
            inspect.signature(build_redis_client).parameters["socket_timeout"].default is None
        )
