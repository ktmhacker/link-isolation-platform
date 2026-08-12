"""Identity, RBAC, and machine credentials (Milestone 2).

Covers SR-ID-01…08. The organising principle is that authorisation is decided in
exactly one place — :mod:`ilip.identity.rbac` — and every entry point asks it the
same question. An endpoint that makes its own access decision is a defect, not a
shortcut, because the authorisation matrix test can only prove what it can see.
"""

from __future__ import annotations

__all__: list[str] = []
