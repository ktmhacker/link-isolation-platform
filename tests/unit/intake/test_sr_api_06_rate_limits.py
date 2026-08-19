"""The rate-limit algorithm — SR-API-06.

Tested here against a dictionary, at the level where the arithmetic lives. The
same limits are then driven over HTTP in
``tests/unit/api/test_sr_api_06_07_09_intake.py``, and against a real Redis in
the integration suite. Three levels because they answer three different
questions: *is the maths right*, *is it wired to the endpoint*, and *does it
hold between processes*.

The clock is passed in rather than read. A limiter that calls ``time.time()``
internally can only be tested by sleeping, which makes the suite slow and
flaky — and, worse, makes the window-boundary cases below untestable, since
they are the ones that need the clock placed exactly.
"""

from __future__ import annotations

import pytest

from ilip.intake.limits import (
    InMemoryCounterStore,
    LimitScope,
    RateLimit,
    RateLimiter,
)

pytestmark = pytest.mark.security

WINDOW = 60


def limiter(**limits: int) -> RateLimiter:
    return RateLimiter(
        InMemoryCounterStore(),
        {LimitScope[name]: RateLimit(value, WINDOW) for name, value in limits.items()},
    )


def keys(
    user: str = "alice", device: str | None = None, tenant: str = "t1"
) -> dict[LimitScope, str]:
    result = {LimitScope.user: user, LimitScope.tenant: tenant}
    if device is not None:
        result[LimitScope.device] = device
    return result


class TestTheBudgetIsEnforced:
    async def test_requests_inside_the_budget_are_allowed(self) -> None:
        rate = limiter(user=3, tenant=100)
        for _ in range(3):
            assert (await rate.check(keys(), now=1000.0)).allowed is True

    async def test_the_request_past_the_budget_is_refused(self) -> None:
        rate = limiter(user=3, tenant=100)
        for _ in range(3):
            await rate.check(keys(), now=1000.0)
        decision = await rate.check(keys(), now=1000.0)
        assert decision.allowed is False
        assert decision.scope is LimitScope.user

    async def test_a_refusal_carries_a_usable_retry_after(self) -> None:
        """Never zero: `Retry-After: 0` invites an immediate retry that is
        certain to be refused again."""
        rate = limiter(user=1, tenant=100)
        await rate.check(keys(), now=1000.0)
        decision = await rate.check(keys(), now=1000.0)
        assert decision.retry_after_seconds is not None
        assert 1 <= decision.retry_after_seconds <= WINDOW


class TestTheScopesAreIndependent:
    """Three axes, three different abuses. A limiter that checks only the
    narrowest is a limiter an attacker widens."""

    async def test_one_users_flood_does_not_block_another(self) -> None:
        rate = limiter(user=2, tenant=100)
        for _ in range(3):
            await rate.check(keys(user="alice"), now=1000.0)
        assert (await rate.check(keys(user="bob"), now=1000.0)).allowed is True

    async def test_the_tenant_limit_catches_what_the_user_limits_miss(self) -> None:
        """Ten users each well inside their own budget still add up. Without the
        tenant scope, a compromised integration spreads across accounts and
        never trips anything."""
        rate = limiter(user=10, tenant=15)
        for index in range(15):
            assert (await rate.check(keys(user=f"user-{index % 10}"), now=1000.0)).allowed

        decision = await rate.check(keys(user="user-0"), now=1000.0)
        assert decision.allowed is False
        assert decision.scope is LimitScope.tenant

    async def test_the_device_limit_catches_one_machine_across_many_users(self) -> None:
        """A compromised endpoint agent submits as whoever is logged in. Every
        user stays inside their own budget; the device does not."""
        rate = limiter(user=10, device=5, tenant=1000)
        for index in range(5):
            assert (
                await rate.check(keys(user=f"u{index}", device="dev-1"), now=1000.0)
            ).allowed

        decision = await rate.check(keys(user="u9", device="dev-1"), now=1000.0)
        assert decision.allowed is False
        assert decision.scope is LimitScope.device

    async def test_the_narrowest_breached_scope_is_reported(self) -> None:
        """A client told "tenant limit" when it is personally the problem will
        keep retrying and blame the platform."""
        rate = limiter(user=1, device=1, tenant=1)
        await rate.check(keys(user="alice", device="dev-1"), now=1000.0)
        decision = await rate.check(keys(user="alice", device="dev-1"), now=1000.0)
        assert decision.scope is LimitScope.user

    async def test_a_key_cannot_collide_across_scopes(self) -> None:
        """A user id and a device id that happen to match the same string are
        two different budgets."""
        rate = limiter(user=1, device=1, tenant=100)
        assert (await rate.check(keys(user="same", device="same"), now=1000.0)).allowed
        decision = await rate.check(keys(user="same", device="same"), now=1000.0)
        assert decision.allowed is False


class TestTheWindowSlides:
    async def test_the_budget_returns_after_the_window(self) -> None:
        rate = limiter(user=2, tenant=100)
        for _ in range(2):
            await rate.check(keys(), now=1000.0)
        assert (await rate.check(keys(), now=1000.0)).allowed is False
        # Two whole windows later there is nothing left to weight.
        assert (await rate.check(keys(), now=1000.0 + 2 * WINDOW)).allowed is True

    async def test_the_fixed_window_boundary_burst_is_defeated(self) -> None:
        """The reason this is a sliding counter and not a fixed one.

        A fixed window lets a caller spend its whole allowance in the last
        second of one window and again in the first second of the next — twice
        the configured rate, through a limiter reporting compliance. Here the
        previous window is still weighted at nearly its full value one second
        into the new one, so almost nothing is admitted.

        Asserted as a bound rather than as zero, because the sliding *counter*
        is an approximation: one second in, the previous window is weighted at
        59/60, which leaves a sliver of headroom. A sliver is not a doubling.
        """
        rate = limiter(user=10, tenant=1000)
        end_of_window = 2 * WINDOW - 1.0
        for _ in range(10):
            assert (await rate.check(keys(), now=end_of_window)).allowed

        start_of_next = 2 * WINDOW + 1.0
        admitted = 0
        for _ in range(10):
            if (await rate.check(keys(), now=start_of_next)).allowed:
                admitted += 1
        assert admitted <= 2, "the window boundary admitted a second burst"

    async def test_the_weighting_decays_across_the_window(self) -> None:
        """Halfway through the following window, roughly half the previous
        window's traffic still counts — so half the budget is back."""
        rate = limiter(user=10, tenant=1000)
        for _ in range(10):
            await rate.check(keys(), now=2 * WINDOW - 1.0)

        # 90% through the next window: only ~10% of the previous count remains.
        assert (await rate.check(keys(), now=3 * WINDOW - 6.0)).allowed is True


class TestARefusalDoesNotConsumeBudget:
    async def test_hammering_while_blocked_does_not_extend_the_block(self) -> None:
        """Otherwise a badly-written retry loop punishes itself indefinitely
        while a patient attacker simply waits, and `Retry-After` becomes a
        number the platform knows to be wrong."""
        rate = limiter(user=2, tenant=1000)
        for _ in range(2):
            await rate.check(keys(), now=1000.0)
        for _ in range(50):
            assert (await rate.check(keys(), now=1000.0)).allowed is False

        # One whole window on, the fifty refusals have not been counted.
        assert (await rate.check(keys(), now=1000.0 + WINDOW + 1)).allowed is True

    async def test_a_narrow_refusal_does_not_charge_the_wider_scope(self) -> None:
        """A request the user's own limit refused must not be billed to the
        tenant — one noisy account would otherwise consume the organisation's
        budget."""
        rate = limiter(user=1, tenant=5)
        assert (await rate.check(keys(user="alice"), now=1000.0)).allowed is True
        for _ in range(20):
            assert (await rate.check(keys(user="alice"), now=1000.0)).allowed is False

        # Alice spent one unit of the tenant budget, not twenty-one. Four more
        # callers therefore still fit inside a tenant limit of five.
        for name in ("bob", "carol", "dave", "erin"):
            assert (await rate.check(keys(user=name), now=1000.0)).allowed is True


class TestTheConfigurationIsRefusedWhenItIsNotALimit:
    @pytest.mark.parametrize(("limit", "window"), [(0, 60), (-1, 60), (5, 0), (5, -1)])
    def test_a_nonsense_limit_raises(self, limit: int, window: int) -> None:
        """A limit of zero is a disabled endpoint written as a number, and a
        window of zero divides by nothing. Both should fail at construction, not
        at the first request."""
        with pytest.raises(ValueError):
            RateLimit(limit, window)


class TestTheInMemoryStoreDoesNotGrowForever:
    async def test_stale_windows_are_dropped(self) -> None:
        """A dev process left running for a week must not accumulate one entry
        per key per minute."""
        store = InMemoryCounterStore()
        for minute in range(200):
            await store.increment("k", window_seconds=WINDOW, now=minute * WINDOW + 1.0)
        assert len(store._counts) <= 2
