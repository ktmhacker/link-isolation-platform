"""The supervisor process: lease, detonate, acknowledge, repeat.

Boots with an empty secret store like every other component here. Without Redis
it starts, says what it cannot do, and idles — which is the same contract the API
keeps, and for the same reason: a platform that refuses to start without every
credential is a platform nobody can demo or bisect.

**Concurrency is a hard cap, not a target.** Each detonation is a container with
a memory and CPU reservation, so an unbounded worker pool does not degrade
gracefully — it exhausts the host and takes the control plane on the same host
down with it. The semaphore is the authoritative cap SPEC.md §4 (Q-1) refers to;
intake's `queue_max_depth` is the early refusal in front of it.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import sys

from ilip.core.config import Settings, get_settings
from ilip.core.logging import configure_logging, get_logger
from ilip.detonation.contract import ResultRejected
from ilip.intake.queue import JOB_FIELDS, QueueUnavailable
from ilip.supervisor.isolation import IsolationClass, IsolationUnavailable
from ilip.supervisor.runner import DockerCliRunner
from ilip.supervisor.service import Supervisor, SupervisorConfig

_log = get_logger(__name__)

#: How long a lease call blocks before returning empty. Long enough that an idle
#: supervisor is not a busy loop, short enough that shutdown is prompt.
_LEASE_BLOCK_MS = 2000

#: Pause after an unreachable queue, so a Redis outage produces one line every
#: few seconds rather than a crash-loop.
_LEASE_RETRY_SECONDS = 5.0


def build_config(settings: Settings) -> SupervisorConfig:
    return SupervisorConfig(
        image=settings.detonation_image,
        network=settings.detonation_network,
        job_root=settings.supervisor_job_root,
        job_root_host=settings.resolved_job_root_host,
        timeout_seconds=settings.detonation_timeout_seconds,
        min_isolation_class=IsolationClass(settings.min_isolation_class),
        egress_proxy_url=settings.detonation_egress_proxy_url,
        egress_token_secret=(
            settings.egress_token_secret.get_secret_value()
            if settings.egress_token_secret is not None
            else None
        ),
        egress_token_ttl_seconds=settings.egress_token_ttl_seconds,
        memory=settings.detonation_memory,
        cpus=settings.detonation_cpus,
        pids_limit=settings.detonation_pids_limit,
        tmpfs_size=settings.detonation_tmpfs_size,
        seccomp_profile=settings.detonation_seccomp_profile,
    )


async def _run_one(supervisor: Supervisor, fields: dict[str, str]) -> None:
    """Detonate one leased job.

    The job payload is validated here rather than trusted: SPEC.md §4 says the
    consumer treats a non-conforming job as a security event, not a parse error,
    because a malformed entry on the stream means either a version skew or
    something writing to Redis that should not be.
    """
    unexpected = set(fields) - JOB_FIELDS
    if unexpected or not fields.get("submission_id") or not fields.get("url"):
        _log.warning("job_payload_rejected", unexpected=sorted(unexpected))
        return
    try:
        record = await supervisor.detonate(
            submission_id=fields["submission_id"],
            url=fields["url"],
            trace_id=fields.get("trace_id", ""),
            caps_profile=fields.get("caps_profile", "standard"),
        )
    except IsolationUnavailable as exc:
        # SR-DET-14. Not a job failure — a deployment that cannot run jobs at
        # all. Logged at error so it is not lost among ordinary detonations.
        _log.error("detonation_refused_isolation", reason=str(exc))
        return
    except ResultRejected as exc:
        _log.warning("detonation_result_rejected", reason=exc.rejection.value)
        return

    _log.info(
        "detonation_finished",
        submission_id=record.submission_id,
        job_id=record.job_id,
        status=record.status,
        timed_out=record.timed_out,
        isolation_class=record.isolation.isolation_class.value,
        artifacts=len(record.collected.artifacts) if record.collected else 0,
    )


async def _serve(settings: Settings) -> int:
    supervisor = Supervisor(build_config(settings), DockerCliRunner())
    settings.supervisor_job_root.mkdir(parents=True, exist_ok=True)

    from ilip.intake.redis_backend import (
        RedisStreamConsumer,
        build_redis_client,
        lease_socket_timeout,
    )

    # A client of its own, with a socket timeout that outlives the blocking
    # lease. Sharing the API's client here would mean every idle poll times out
    # at the socket before Redis has finished not-answering — see
    # `build_redis_client`.
    client = build_redis_client(
        settings, socket_timeout=lease_socket_timeout(settings, _LEASE_BLOCK_MS)
    )
    if client is None:
        _log.warning(
            "supervisor_idle",
            reason="no_redis_configured",
            detail="the supervisor has no queue to lease from; set ILIP_REDIS_URL",
        )
        await _wait_for_signal()
        return 0

    consumer = RedisStreamConsumer(
        client,
        stream=settings.queue_stream,
        group=settings.queue_consumer_group,
        consumer=os.environ.get("HOSTNAME", "supervisor-1"),
    )
    await consumer.ensure_group()
    _log.info(
        "supervisor_started",
        stream=settings.queue_stream,
        image=settings.detonation_image,
        network=settings.detonation_network,
        min_isolation_class=settings.min_isolation_class,
        concurrency=settings.detonation_concurrency,
    )

    stopping = asyncio.Event()
    _install_signal_handlers(stopping)
    limiter = asyncio.Semaphore(settings.detonation_concurrency)
    running: set[asyncio.Task[None]] = set()

    while not stopping.is_set():
        try:
            leased = await consumer.lease(count=1, block_ms=_LEASE_BLOCK_MS)
        except QueueUnavailable as exc:
            # A long-running worker does not exit because the queue blinked.
            # Exiting looks like fail-closed and is not: the restart policy
            # brings it straight back, so the process crash-loops instead of
            # waiting, and the log fills with tracebacks that hide the one that
            # mattered. Nothing is detonated while the queue is unreachable
            # either way — the difference is only whether the failure is legible.
            _log.warning("job_lease_unavailable", error_type=type(exc).__name__)
            await asyncio.sleep(_LEASE_RETRY_SECONDS)
            continue
        for message_id, fields in leased:

            async def _process(
                message_id: str = message_id, fields: dict[str, str] = fields
            ) -> None:
                async with limiter:
                    try:
                        await _run_one(supervisor, fields)
                    finally:
                        # After the work, never before: a job acked at lease time
                        # is a job lost if this process dies mid-detonation.
                        await consumer.acknowledge(message_id)

            task = asyncio.create_task(_process())
            running.add(task)
            task.add_done_callback(running.discard)

    if running:
        await asyncio.gather(*running, return_exceptions=True)
    return 0


async def _wait_for_signal() -> None:
    stopping = asyncio.Event()
    _install_signal_handlers(stopping)
    await stopping.wait()


def _install_signal_handlers(stopping: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(name, stopping.set)


def main() -> int:
    settings = get_settings()
    configure_logging(settings)
    try:
        return asyncio.run(_serve(settings))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
