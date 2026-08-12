"""Supply-chain and developer-tooling scripts.

This is a package rather than a loose directory so that the gates in it —
``check_pinned``, ``check_images`` — are importable, and therefore testable, as
``scripts.check_pinned``. A security gate that cannot be unit-tested tends to be
a security gate nobody has verified.
"""
