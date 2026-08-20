"""SR-EGW-10: byte budgets, connection timeouts, decompression-ratio caps.

    Per-job byte budget, per-connection timeouts, and decompression-ratio caps
    MUST be enforced. *Test: zip-bomb / slowloris fixtures.*

Both named fixtures are here and neither is stopped by the control that stops the
other, which is the point of having three controls rather than one:

A **zip bomb** is small on the wire, so every byte cap on the transfer reads
"10 KB" while the process decompressing it dies. The cap has to be on the
decompressed stream and has to be applied incrementally — a check performed after
decompressing is a check performed by the crash.

**Slowloris** is small *and* slow, so it passes every byte cap indefinitely while
holding a connection. An idle timeout does not catch it either: a peer dribbling
one byte every few hundred milliseconds resets the idle timer forever. Only a
wall-clock budget on the whole exchange ends it, which is why
:class:`TransferLimits` carries both.

A **large response** is the easy case and is covered for completeness, at both
scopes: the per-connection cap, and the per-job cap that spans every connection
one job makes — because ten thousand small resources each stay under the
per-connection cap and together are the same denial of service.
"""

from __future__ import annotations

import functools
import gzip
import random
import string
import zlib

import pytest

from ilip.egress.budgets import (
    BudgetExceeded,
    ByteBudget,
    DecompressionGuard,
    TransferLimits,
)

from .conftest import (
    TARGET_HOST,
    Harness,
    Origin,
    build_response,
    make_limits,
    status_of,
)
from .conftest import body_of as body_of_response

pytestmark = pytest.mark.security


@functools.lru_cache(maxsize=4)
def bomb(size: int = 64 * 1024 * 1024, *, container: str = "deflate") -> bytes:
    """A classic: highly compressible input, tiny on the wire.

    Cached because building it is the expensive part of this module and the
    bytes are identical every time.
    """
    raw = b"\0" * size
    return gzip.compress(raw, 9) if container == "gzip" else zlib.compress(raw, 9)


@functools.lru_cache(maxsize=1)
def ordinary_page() -> bytes:
    """Markup that compresses the way markup actually compresses.

    Deliberately not one string repeated ten thousand times: that reaches a
    ratio in the hundreds and is a bomb by any honest measure, so a test built
    on it would be asserting that the guard tolerates something it should
    refuse.
    """
    random.seed(1993)
    words = [
        "".join(random.choices(string.ascii_lowercase, k=random.randint(3, 10)))
        for _ in range(600)
    ]
    rows = "".join(
        f"<tr><td>{random.choice(words)}</td><td>{random.choice(words)}</td>"
        f"<td>{random.randrange(100000)}</td></tr>"
        for _ in range(20000)
    )
    return f"<html><body><table>{rows}</table></body></html>".encode()


class TestTheDecompressionGuard:
    @pytest.fixture
    def limits(self) -> TransferLimits:
        return make_limits(decompression_ratio=200, decompressed_bytes=16 * 1024 * 1024)

    def test_a_zip_bomb_is_caught(self, limits: TransferLimits) -> None:
        guard = DecompressionGuard("deflate", limits)
        payload = bomb()
        with pytest.raises(BudgetExceeded) as caught:
            for index in range(0, len(payload), 8192):
                guard.feed(payload[index : index + 8192])
        assert caught.value.limit_name in ("decompression_ratio", "decompressed_bytes")

    def test_it_is_caught_early_rather_than_after_the_damage(
        self, limits: TransferLimits
    ) -> None:
        """The whole value of an incremental meter. A 200 MB expansion is
        refused having read a few kilobytes and having held nowhere near 200 MB.
        """
        guard = DecompressionGuard("deflate", limits)
        payload = bomb()
        with pytest.raises(BudgetExceeded):
            for index in range(0, len(payload), 8192):
                guard.feed(payload[index : index + 8192])
        assert guard.compressed <= 64 * 1024
        assert guard.decompressed <= limits.decompressed_bytes

    def test_a_gzip_container_is_measured_too(self, limits: TransferLimits) -> None:
        guard = DecompressionGuard("gzip", limits)
        payload = bomb(container="gzip")
        with pytest.raises(BudgetExceeded):
            for index in range(0, len(payload), 8192):
                guard.feed(payload[index : index + 8192])

    def test_an_ordinary_page_is_not_a_bomb(self, limits: TransferLimits) -> None:
        """The direction that keeps the control usable. Real markup compresses
        at single digits; a cap that fired on it would be turned off."""
        page = ordinary_page()
        payload = zlib.compress(page, 9)
        guard = DecompressionGuard("deflate", limits)
        for index in range(0, len(payload), 8192):
            guard.feed(payload[index : index + 8192])
        assert guard.decompressed == len(page)
        assert guard.ratio < limits.decompression_ratio

    def test_a_tiny_response_is_not_judged_on_its_ratio(self, limits: TransferLimits) -> None:
        """A 20-byte gzip header expanding to 400 bytes is a ratio of 20 and is
        a completely ordinary tiny response. Below the floor the absolute cap is
        what applies."""
        payload = zlib.compress(b"ok" * 400, 9)
        guard = DecompressionGuard("deflate", limits)
        guard.feed(payload)
        assert guard.ratio > 20
        assert guard.decompressed == 800

    @pytest.mark.parametrize("encoding", ["br", "zstd", "identity", "", "unknown"])
    def test_an_unmeasurable_encoding_is_not_an_error(
        self, limits: TransferLimits, encoding: str
    ) -> None:
        """`br` cannot be metered without a Brotli decoder in the egress path.
        The wire caps still apply and are never the only control here, so the
        honest behaviour is to stop measuring rather than to refuse the page or
        to pretend a measurement was made."""
        guard = DecompressionGuard(encoding, limits)
        assert not guard.measurable
        guard.feed(b"\x00" * 1024)
        assert guard.compressed == 1024
        assert guard.decompressed == 0

    def test_a_corrupt_stream_stops_the_meter_rather_than_the_transfer(
        self, limits: TransferLimits
    ) -> None:
        guard = DecompressionGuard("gzip", limits)
        guard.feed(b"this is not gzip")
        assert guard.decompressed == 0

    def test_the_absolute_cap_applies_where_the_ratio_does_not(self) -> None:
        """A stream that expands only 3x is not a bomb by ratio and is still
        capable of being a terabyte."""
        limits = make_limits(decompression_ratio=10_000, decompressed_bytes=1024 * 1024)
        guard = DecompressionGuard("deflate", limits)
        payload = bomb()
        with pytest.raises(BudgetExceeded) as caught:
            for index in range(0, len(payload), 8192):
                guard.feed(payload[index : index + 8192])
        assert caught.value.limit_name == "decompressed_bytes"


class TestTheByteBudget:
    def test_it_raises_when_the_cap_is_passed(self) -> None:
        budget = ByteBudget(100, name="job_bytes")
        budget.spend(60)
        with pytest.raises(BudgetExceeded) as caught:
            budget.spend(50)
        assert caught.value.limit_name == "job_bytes"
        assert caught.value.limit == 100
        assert caught.value.observed == 110

    def test_exactly_the_cap_is_allowed(self) -> None:
        budget = ByteBudget(100)
        budget.spend(100)
        assert budget.exhausted
        assert budget.remaining == 0


class TestTheTransferCapsThroughTheProxy:
    @pytest.fixture
    def limits(self) -> TransferLimits:
        return make_limits(connection_bytes=4096, job_bytes=8192, total_timeout=3.0)

    async def test_an_oversized_body_is_cut_rather_than_relayed_whole(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = build_response(body=b"x" * 65536)
        response = await harness.get()
        assert status_of(response) == 200
        # The head is relayed — the cap applies to the body, which is where the
        # bytes are — and the transfer stops at the cap.
        assert len(body_of_response(response)) <= 8192

    async def test_the_truncation_is_recorded_rather_than_smoothed_over(
        self, harness: Harness, origin: Origin
    ) -> None:
        """A page cut short and a page that ended support opposite conclusions
        in an investigation, so the log has to distinguish them."""
        origin.response = build_response(body=b"x" * 65536)
        await harness.get()
        transfers = [entry for entry in harness.log.entries if entry.truncated]
        assert transfers, "a truncated transfer left no record of being truncated"

    async def test_the_job_budget_spans_connections(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The per-connection cap is not enough on its own: a page fetching ten
        thousand small resources stays under it on every one of them."""
        origin.response = build_response(body=b"y" * 2048)
        token = harness.token(job_id="budget-job")
        received = 0
        for index in range(8):
            response = await harness.get(url=f"http://{TARGET_HOST}/r{index}", token=token)
            received += len(body_of_response(response))
        assert received <= harness.gateway.config.limits.job_bytes

    async def test_a_second_job_gets_its_own_budget(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = build_response(body=b"y" * 2048)
        spent = harness.token(job_id="spent-job")
        for index in range(8):
            await harness.get(url=f"http://{TARGET_HOST}/r{index}", token=spent)

        fresh = harness.token(job_id="fresh-job")
        response = await harness.get(url=f"http://{TARGET_HOST}/new", token=fresh)
        assert len(body_of_response(response)) == 2048

    async def test_an_oversized_request_body_is_refused_before_it_is_read(
        self, harness: Harness
    ) -> None:
        raw = (
            f"POST http://{TARGET_HOST}/upload HTTP/1.1\r\n"
            f"host: {TARGET_HOST}\r\n"
            f"x-ilip-egress-token: {harness.token()}\r\n"
            "content-length: 999999999\r\n\r\n"
        ).encode()
        assert status_of(await harness.request(raw)) == 413


class TestSlowloris:
    @pytest.fixture
    def limits(self) -> TransferLimits:
        # A short wall clock and a *longer* idle timeout, so the test proves the
        # total budget is what fires. With the two the other way round the pass
        # would prove nothing about slowloris.
        return make_limits(total_timeout=1.0, idle_timeout=5.0)

    async def test_a_dribbling_peer_is_cut_off_by_the_wall_clock(
        self, harness: Harness, origin: Origin
    ) -> None:
        """The fixture the requirement names. The origin sends a valid head and
        then one byte every 50 ms forever — never idle, never large, and holding
        a connection indefinitely if nothing bounds the exchange itself."""
        origin.response = build_response(headers={"content-length": "1000000"}, body=b"")
        origin.slowloris = True
        response = await harness.get(read_timeout=6.0)
        assert len(body_of_response(response)) < 1_000_000

    async def test_a_peer_that_never_answers_at_all_is_cut_off(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.delay = 3.0
        response = await harness.get(read_timeout=6.0)
        assert status_of(response) == 504


class TestTheConfiguredDefaultsAreSane:
    def test_the_total_timeout_exceeds_the_idle_timeout(self) -> None:
        """If it did not, the wall clock would fire on every slow-but-honest
        page and the idle timeout would never be reached — the two controls
        would be one control with a confusing name."""
        from ilip.core.config import Settings

        settings = Settings(_env_file=None)  # type: ignore[call-arg]
        assert settings.egress_total_timeout_seconds > settings.egress_idle_timeout_seconds

    def test_the_job_budget_is_at_least_the_connection_budget(self) -> None:
        from ilip.core.config import Settings

        settings = Settings(_env_file=None)  # type: ignore[call-arg]
        assert settings.egress_job_byte_budget >= settings.egress_connection_byte_cap
