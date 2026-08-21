"""Sandbox entry point: read the job, detonate, always write a result.

Exit codes are for the supervisor's logs, not for its decisions — it reads the
result file, and a sandbox that exits 0 having written nothing is a failed job
regardless of what it claims. The codes are still distinct because "could not
read the job" and "the page would not load" are different operational problems.
"""

from __future__ import annotations

import asyncio
import os
import sys

from ilip.detonation.agent import detonate, job_paths_from_env, write_failure, write_result
from ilip.detonation.caps import resolve_caps
from ilip.detonation.contract import parse_job_descriptor

_EXIT_OK = 0
_EXIT_BAD_JOB = 2
_EXIT_DETONATION_FAILED = 3


async def _main() -> int:
    job_dir, out_dir = job_paths_from_env()
    try:
        descriptor = parse_job_descriptor((job_dir / "job.json").read_bytes())
        caps = resolve_caps(descriptor.caps)
    except Exception as exc:
        write_failure(out_dir, f"job descriptor unusable: {type(exc).__name__}")
        return _EXIT_BAD_JOB

    proxy_url = os.environ.get("ILIP_EGRESS_PROXY_URL") or None
    try:
        output = await detonate(descriptor, caps, out_dir, proxy_url=proxy_url)
    except Exception as exc:
        write_failure(out_dir, f"detonation aborted: {type(exc).__name__}")
        return _EXIT_DETONATION_FAILED

    write_result(out_dir, output)
    return _EXIT_OK if output.status == "complete" else _EXIT_DETONATION_FAILED


def main() -> int:
    return asyncio.run(_main())


if __name__ == "__main__":
    sys.exit(main())
