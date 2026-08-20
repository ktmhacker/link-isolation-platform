"""Byte budgets, timeouts and decompression caps — SR-EGW-10.

Three separate resource attacks arrive through the same socket and none of the
three is stopped by the control that stops the others:

**A large response** is stopped by a byte cap. Straightforward, and the one
everybody implements.

**A decompression bomb** is not, because it is small on the wire. Ten kilobytes
of gzip expands to ten gigabytes, so a byte cap on the *transferred* bytes reads
"10 KB" while the process that decompresses it dies. The cap therefore has to be
applied to the *decompressed* stream, and applied incrementally — a check after
decompressing is a check performed by the crash.

**Slowloris** is stopped by neither, because it is small *and* slow. A target
that sends one byte a minute stays under every byte cap indefinitely while
holding a connection, a worker, and a browser tab. That needs a wall-clock
budget on the whole exchange, not a per-read timeout, because a per-read timeout
resets on every dribbled byte and so never fires.

The budgets nest: a per-connection cap, and a per-job cap spanning every
connection the job makes. A page that fetches ten thousand small resources stays
under the per-connection cap on every one of them and must still be stopped.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from typing import Final

__all__ = [
    "DEFAULT_DECOMPRESSION_RATIO",
    "BudgetExceeded",
    "ByteBudget",
    "DecompressionGuard",
    "TransferLimits",
]

#: A ratio above this is not a document, it is a bomb. Real HTML and JavaScript
#: compress at roughly 3-10x; a large page of repetitive markup — a generated
#: table, a long list of near-identical rows — can reach the high tens. 200
#: leaves several times that as headroom while still being an order of magnitude
#: below the 1000:1 a decompression bomb needs to be worth building.
DEFAULT_DECOMPRESSION_RATIO: Final[int] = 200

#: Below this, the ratio is meaningless — a 12-byte gzip header expanding to
#: 400 bytes is a ratio of 33 and is a completely ordinary tiny response.
_RATIO_FLOOR_BYTES: Final[int] = 8192


class BudgetExceeded(Exception):
    """A transfer limit was reached. The connection is closed, not truncated.

    Truncating and continuing would hand the analysis pipeline a half-page and
    let it draw conclusions from a document the target never finished sending —
    which is a way for an attacker to control what the analyser sees by
    controlling where the cut falls.
    """

    def __init__(self, limit_name: str, limit: int, observed: int) -> None:
        super().__init__(f"{limit_name} exceeded: {observed} > {limit}")
        self.limit_name = limit_name
        self.limit = limit
        self.observed = observed


@dataclass(slots=True)
class ByteBudget:
    """A mutable running total against a cap.

    Shared by reference across every connection belonging to one job, which is
    what makes the per-job cap mean anything.
    """

    limit: int
    name: str = "byte_budget"
    spent: int = 0

    def spend(self, count: int) -> None:
        self.spent += count
        if self.spent > self.limit:
            raise BudgetExceeded(self.name, self.limit, self.spent)

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.spent)

    @property
    def exhausted(self) -> bool:
        return self.spent >= self.limit


@dataclass(frozen=True, slots=True)
class TransferLimits:
    """Everything the gateway enforces on one exchange."""

    #: Bytes on the wire for a single connection.
    connection_bytes: int
    #: Bytes on the wire across every connection in one job.
    job_bytes: int
    #: Seconds to establish the TCP connection.
    connect_timeout: float
    #: Seconds without any data before the peer is considered gone.
    idle_timeout: float
    #: Wall-clock seconds for the whole exchange, regardless of activity. This
    #: is the one that stops slowloris; `idle_timeout` alone does not.
    total_timeout: float
    #: Maximum decompressed:compressed expansion.
    decompression_ratio: int = DEFAULT_DECOMPRESSION_RATIO
    #: Absolute cap on decompressed output, independent of the ratio.
    decompressed_bytes: int = 64 * 1024 * 1024


@dataclass(slots=True)
class DecompressionGuard:
    """Measures expansion of a gzip/deflate stream without materialising it.

    Fed the raw bytes as they arrive; it decompresses in bounded chunks purely
    to *count*, discarding the output. The gateway relays the compressed bytes
    untouched, so the browser still receives exactly what the target sent — this
    is a meter, not a transform, and it deliberately does not become one, because
    re-encoding attacker-authored bytes would add a parser to the trusted path.
    """

    encoding: str
    limits: TransferLimits
    compressed: int = 0
    decompressed: int = 0
    _engine: zlib._Decompress | None = field(default=None, init=False, repr=False)
    _finished: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        normalised = self.encoding.strip().lower()
        if normalised == "gzip":
            # 16 + MAX_WBITS selects the gzip container.
            self._engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif normalised in ("deflate", "zlib"):
            self._engine = zlib.decompressobj()
        else:
            # `br`, `zstd`, `identity`, or anything unrecognised. Unmeasurable
            # here, so the wire-byte caps are what apply — they are unaffected by
            # encoding and are never the only control on this path.
            self._engine = None

    @property
    def measurable(self) -> bool:
        return self._engine is not None

    def feed(self, chunk: bytes) -> None:
        """Account for one chunk of the raw stream.

        Decompression runs in a loop bounded by whichever allowance is tighter,
        the absolute cap or the ratio cap, and stops the moment either is
        crossed. The loop is what makes the ratio measurable at all: a single
        `decompress()` call capped at the absolute limit would let an 8 KB body
        expand to 60 MB without complaint, because 60 MB is under the absolute
        cap — and a 7500:1 expansion is a bomb whatever the absolute number says.
        """
        self.compressed += len(chunk)
        engine = self._engine
        if engine is None or self._finished:
            return

        pending = chunk
        while pending:
            allowance = self._allowance()
            try:
                produced = engine.decompress(pending, max_length=allowance + 1)
            except zlib.error:
                # Malformed or truncated. Not this control's business to
                # complain about: the wire-byte caps still apply, and the
                # browser will make its own decision about a stream it cannot
                # decode. Measuring stops here.
                self._finished = True
                return
            self.decompressed += len(produced)
            self._check()
            pending = engine.unconsumed_tail
            if not produced:
                # No forward progress and nothing raised: the engine wants more
                # input, so this chunk is fully accounted for.
                break

    def _allowance(self) -> int:
        """Decompressed bytes that may still be produced before a cap is hit."""
        absolute = max(0, self.limits.decompressed_bytes - self.decompressed)
        measured = max(self.compressed, _RATIO_FLOOR_BYTES)
        by_ratio = max(0, measured * self.limits.decompression_ratio - self.decompressed)
        return min(absolute, by_ratio)

    def _check(self) -> None:
        if self.decompressed > self.limits.decompressed_bytes:
            raise BudgetExceeded(
                "decompressed_bytes", self.limits.decompressed_bytes, self.decompressed
            )
        if (
            self.compressed >= _RATIO_FLOOR_BYTES
            and self.ratio > self.limits.decompression_ratio
        ):
            raise BudgetExceeded(
                "decompression_ratio", self.limits.decompression_ratio, round(self.ratio)
            )

    @property
    def ratio(self) -> float:
        if not self.compressed:
            return 0.0
        return self.decompressed / self.compressed
