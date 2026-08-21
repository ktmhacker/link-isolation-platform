"""Isolation class: measured, recorded, and fail-closed — SR-DET-13, SR-DET-14.

SPEC.md §11.1 makes an argument worth restating, because it is the reason this
module exists rather than a boolean called ``use_gvisor``:

    The baseline is a fully locked-down standard container and is always
    available. The platform's security thesis rests on *that*, not on gVisor.
    gVisor is depth, not the floor.

So the platform runs on runc without apology — and says so, on every bundle, in
the API, in the UI. The failure mode this closes is not "we ran with weaker
isolation"; it is "we ran with weaker isolation and the evidence does not say
so", which is how a degradation becomes invisible and then becomes an
assumption.

**Detection is a question to the runtime, not to the configuration.** Asking
Docker "is gVisor configured" answers what an operator intended. What the
evidence bundle needs is what the kernel actually did, so the class is derived
from the runtime the daemon reports for the container that ran, and — where the
sandbox can see it — corroborated by the sandbox's own view of
``/proc/version``, which under gVisor says so in as many words. The two are
recorded separately and a disagreement is recorded as a disagreement rather than
resolved: this is evidence, and evidence that quietly picks a winner is worse
than evidence that shows the conflict.

**``min_isolation_class`` fails closed** (SR-DET-14). If the deployment demands
gVisor and the host has runc, jobs are *rejected with a clear error*. Not
downgraded, not warned about, not run anyway with a note. A high-assurance
deployment that silently accepts a weaker class than it asked for has had its
policy knob turned into a suggestion.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Final

__all__ = [
    "ISOLATION_ORDER",
    "IsolationClass",
    "IsolationReport",
    "IsolationUnavailable",
    "classify_runtime",
    "enforce_minimum",
]


class IsolationClass(enum.StrEnum):
    """The three classes SPEC.md §11.1 names, weakest first."""

    standard_hardened = "standard-hardened"
    gvisor = "gvisor"
    microvm = "microvm"


#: Strength order. A list rather than a comparison on the enum, because
#: ``StrEnum`` compares alphabetically and ``"gvisor" < "standard-hardened"`` is
#: true, which would make the policy check silently backwards.
ISOLATION_ORDER: Final[tuple[IsolationClass, ...]] = (
    IsolationClass.standard_hardened,
    IsolationClass.gvisor,
    IsolationClass.microvm,
)

#: Runtime names, as the daemon reports them, mapped to the class they provide.
#: Unknown runtimes fall to the baseline rather than being trusted — an
#: unrecognised name is not evidence of stronger isolation.
_RUNTIME_CLASSES: Final[dict[str, IsolationClass]] = {
    "runc": IsolationClass.standard_hardened,
    "crun": IsolationClass.standard_hardened,
    "runsc": IsolationClass.gvisor,
    "runsc-kvm": IsolationClass.gvisor,
    "gvisor": IsolationClass.gvisor,
    "kata": IsolationClass.microvm,
    "kata-runtime": IsolationClass.microvm,
    "kata-qemu": IsolationClass.microvm,
    "firecracker": IsolationClass.microvm,
}


class IsolationUnavailable(RuntimeError):
    """The deployment's ``min_isolation_class`` cannot be met on this host.

    Deliberately not a subclass of any "job failed" error. A job that fails
    because a page timed out and a job that fails because the platform is not
    allowed to run it at all are different events, and the second is a
    configuration or capacity problem that an operator has to see.
    """


@dataclass(frozen=True, slots=True)
class IsolationReport:
    """What isolation a detonation actually got — recorded on every bundle."""

    #: The class the supervisor will publish.
    isolation_class: IsolationClass
    #: The runtime name the daemon reported, verbatim, so an unrecognised
    #: runtime is visible rather than flattened into the baseline it mapped to.
    runtime_name: str
    #: What the sandbox said about itself, when it could say anything.
    #: ``None`` when the run produced no self-report.
    self_report: str | None = None

    @property
    def corroborated(self) -> bool:
        """Whether the sandbox's own view agrees with the daemon's.

        ``True`` when there is nothing to disagree with. A missing self-report
        is not a contradiction — the sandbox may have been killed before it
        wrote one, which is a normal outcome for a hostile page.
        """
        if self.self_report is None:
            return True
        return classify_self_report(self.self_report) == self.isolation_class


def classify_runtime(runtime_name: str | None) -> IsolationClass:
    """Map a daemon-reported runtime to its class, defaulting to the baseline."""
    if not runtime_name:
        return IsolationClass.standard_hardened
    return _RUNTIME_CLASSES.get(runtime_name.strip().lower(), IsolationClass.standard_hardened)


def classify_self_report(self_report: str) -> IsolationClass:
    """Classify the sandbox's own view of the kernel it is running on.

    gVisor identifies itself in ``/proc/version``. Nothing else here does, so
    the absence of a marker means the baseline — which is the safe direction:
    the worst this can do is under-claim.
    """
    lowered = self_report.lower()
    if "gvisor" in lowered or "runsc" in lowered:
        return IsolationClass.gvisor
    if "kata" in lowered or "firecracker" in lowered:
        return IsolationClass.microvm
    return IsolationClass.standard_hardened


def enforce_minimum(actual: IsolationClass, minimum: IsolationClass) -> None:
    """Refuse the run if the host cannot meet the policy — SR-DET-14.

    Raises :class:`IsolationUnavailable` with a message naming both classes,
    because "isolation unavailable" without the two names is an error an
    operator cannot act on.
    """
    if ISOLATION_ORDER.index(actual) < ISOLATION_ORDER.index(minimum):
        raise IsolationUnavailable(
            f"deployment requires min_isolation_class={minimum.value!r} but this host "
            f"provides {actual.value!r}; refusing to detonate rather than silently "
            f"downgrading (SR-DET-14)"
        )
