"""DET-1 — the detonation sandbox. Holds no secrets and has no route out.

See SPEC.md §3.2 for why this package can be fully compromised without giving an
attacker anything: the code here runs in a network namespace with no default
route, reads its work from a read-only file, and answers through a directory
that :mod:`ilip.supervisor.collector` reads with a strict parser.
"""
