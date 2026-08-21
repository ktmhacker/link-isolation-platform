"""The caps a detonation runs under — SR-DET-09.

A *profile name* travels on the queue; the numbers live here and are chosen by
the supervisor from its own configuration. That split is the point. If the job
payload carried the numbers, whatever wrote the job could widen them, and the
component being constrained would be reading its constraints from a message it
might itself have influenced. The queue says ``"standard"``; this module says
what standard means.

Every cap is a defence against a specific behaviour rather than a tidy-looking
limit:

``max_redirects``
    A chain that never terminates. Distinct from the gateway's own redirect cap
    (:data:`ilip.core.config.Settings.egress_max_redirects`) because they answer
    different questions — the gateway bounds one *connection's* hops, this
    bounds the *page's* navigation chain, and a page can navigate itself without
    the gateway ever seeing a 3xx.

``max_page_loads``
    ``location.href`` in a loop, which is navigation rather than redirection and
    so is invisible to the redirect cap.

``max_total_download_bytes`` / ``max_response_bytes``
    Disk-fill by way of the browser. The tmpfs cap (SR-DET-08) is the physical
    floor under this; these are the polite version that fails the job cleanly
    instead of wedging the writer.

``max_screenshots`` / ``max_console_lines``
    Evidence that grows without bound is a denial of service against the
    *supervisor*, which has to read it back under SR-SUP-06's caps. A sandbox
    that writes more than the collector will read produces a job that always
    fails at collection — so the two sets of numbers have to be chosen together,
    which is why :func:`CapsProfile.result_bytes_ceiling` exists.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

__all__ = [
    "CAPS_PROFILES",
    "STANDARD",
    "CapsProfile",
    "UnknownCapsProfile",
    "resolve_caps",
]


class UnknownCapsProfile(ValueError):
    """The job named a profile this supervisor does not define.

    Fail-closed: an unrecognised name is refused rather than silently resolved
    to ``standard``. A job asking for a profile that does not exist is either a
    version skew or a forged payload, and both deserve a stop.
    """


@dataclass(frozen=True, slots=True)
class CapsProfile:
    """One named set of limits. Frozen: a cap that can be mutated after the
    launch decision is a cap that can be mutated by whatever the launch loaded."""

    name: str
    max_redirects: int = 15
    max_page_loads: int = 5
    max_total_download_bytes: int = 25 * 1024 * 1024
    max_response_bytes: int = 8 * 1024 * 1024
    max_screenshots: int = 5
    max_console_lines: int = 500
    #: Wall clock the *sandbox* aims for. The supervisor's kill is longer and is
    #: the one that matters (SR-DET-07); this is the sandbox trying to finish
    #: tidily first so the common case produces evidence rather than a corpse.
    page_timeout_seconds: float = 20.0

    def result_bytes_ceiling(self) -> int:
        """The largest result directory this profile can legitimately produce.

        Used to check the collector's caps against the sandbox's, so a profile
        cannot be widened into a shape the supervisor will always reject. The
        screenshot allowance is generous per-shot on purpose: a full-page PNG of
        a hostile site is not a thumbnail.
        """
        return (
            self.max_total_download_bytes
            + (self.max_screenshots * 4 * 1024 * 1024)
            + (1024 * 1024)
        )


#: The one profile in Stage 1. SPEC.md §12.1 keeps the profile *set* small
#: deliberately: every additional profile is another combination of limits that
#: the fixture corpus has to prove, and an unproven cap is a cap that has never
#: been observed to hold.
STANDARD: Final[CapsProfile] = CapsProfile(name="standard")

CAPS_PROFILES: Final[dict[str, CapsProfile]] = {STANDARD.name: STANDARD}


def resolve_caps(profile_name: str) -> CapsProfile:
    """Look up a profile by the name carried on the job, or refuse."""
    try:
        return CAPS_PROFILES[profile_name]
    except KeyError:
        raise UnknownCapsProfile(f"no such caps profile: {profile_name!r}") from None
