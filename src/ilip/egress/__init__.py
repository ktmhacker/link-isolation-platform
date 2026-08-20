"""EGW-1 — the egress gateway (SPEC.md §4, §6.2, §9.2).

The only route out of the detonation zone, and the component that decides what
"out" is allowed to mean. Nothing here imports from :mod:`ilip.api` or
:mod:`ilip.db`: the gateway runs on a network with no path to the control plane
(SPEC.md §3.2), so a dependency on either would be a dependency it could not
satisfy at runtime — and the import graph is the cheapest place to notice that.
"""

from __future__ import annotations

__all__ = ["__doc__"]
