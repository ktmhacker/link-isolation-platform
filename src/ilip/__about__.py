"""Build identity for ILIP.

Kept free of imports so it can be read by build tooling without importing the
package. ``BUILD_SHA``/``BUILD_TIME`` are injected at image build time; they are
non-secret by construction and are safe to expose on ``/version``.
"""

from __future__ import annotations

import os

__version__ = "0.1.0"

#: Populated by the container build (``--build-arg``). "unknown" outside a build.
BUILD_SHA: str = os.environ.get("ILIP_BUILD_SHA", "unknown")
BUILD_TIME: str = os.environ.get("ILIP_BUILD_TIME", "unknown")
