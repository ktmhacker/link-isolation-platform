"""The code that runs inside the sandbox — DET-1.

It trusts nothing and holds nothing. It reads one job file, loads one URL under
caps, writes one result directory, and exits. It has no queue identity, no
database, no artifact store, and no route to any of them (SPEC.md §3.2). If this
process is fully compromised on its first page load, the attacker has a browser
in a network namespace with no default route and a directory whose contents are
about to be parsed by :mod:`ilip.supervisor.contract`'s strict reader.

**Everything here is written on the assumption that it will be compromised.**
That changes what the code does in two visible ways:

- It never decides anything the supervisor could decide instead. It does not
  choose its caps (they arrive in the job file, chosen by the supervisor from
  its own configuration), it does not name its artifacts' storage keys, and it
  does not report which submission it is. Its output is evidence, not a claim.
- It always writes a result, including when it fails. A sandbox that dies
  silently is indistinguishable from a sandbox that was killed for taking too
  long, and the supervisor would have to guess. :func:`write_failure` exists so
  that the common bad case still produces a parseable answer.

**Chromium's own sandbox is off, and that is the honest trade.** SR-DET-04
requires every Linux capability dropped and none added back; Chromium's zygote
sandbox needs ``CLONE_NEWUSER``, which the default seccomp profile blocks and
which would otherwise want ``SYS_ADMIN`` handed back. Rather than re-arm the
browser's internal sandbox by weakening the container's, the container *is* the
sandbox: no caps, read-only rootfs, non-root, seccomp on, no network route to
anything that matters. This is stated in MILESTONES.md as a known limitation
rather than buried here, because it is the one place where a reader could
reasonably expect two layers and gets one.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from ilip.detonation.caps import CapsProfile
from ilip.detonation.contract import (
    RESULT_SCHEMA_VERSION,
    JobDescriptor,
)

__all__ = [
    "DetonationOutput",
    "build_result_payload",
    "detonate",
    "self_report_kernel",
    "write_failure",
    "write_result",
]

#: Written last, so a supervisor that finds it knows the artifacts beside it are
#: complete. Not a guarantee — a killed sandbox leaves whatever it had — but it
#: makes the ordinary case unambiguous.
RESULT_FILENAME: Final[str] = "result.json"

_SCREENSHOT_NAME: Final[str] = "screenshot-{index}.png"
_DOM_NAME: Final[str] = "dom-snapshot.html"


@dataclass(slots=True)
class DetonationOutput:
    """What one detonation produced, before it is serialised."""

    status: str = "failed"
    final_url: str = ""
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    page_title: str = ""
    console_lines: list[str] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    isolation_self_report: str | None = None


def self_report_kernel() -> str:
    """What the sandbox believes it is running on — corroborates SR-DET-13.

    gVisor announces itself in ``/proc/version``. The supervisor compares this
    with the runtime the daemon reported and records a disagreement rather than
    resolving it; see :mod:`ilip.supervisor.isolation`.
    """
    try:
        return Path("/proc/version").read_text(encoding="utf-8", errors="replace")[:256].strip()
    except OSError:
        return "unavailable"


def build_result_payload(output: DetonationOutput) -> dict[str, Any]:
    """The exact JSON object the supervisor will validate.

    Note what is *not* here: no submission id, no trace id, no tenant. The
    supervisor's schema would refuse them as unknown fields, and this function
    is the reason it never has to — the sandbox has nowhere to put a claim about
    which job it was.
    """
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "status": output.status,
        "final_url": output.final_url,
        "redirect_chain": output.redirect_chain,
        "page_title": output.page_title,
        "console_lines": output.console_lines,
        "artifacts": output.artifacts,
        "error": output.error,
        "isolation_self_report": output.isolation_self_report,
    }


def write_result(out_dir: Path, output: DetonationOutput) -> Path:
    """Serialise the result last, after every artifact it references."""
    target = out_dir / RESULT_FILENAME
    payload = json.dumps(build_result_payload(output), separators=(",", ":"), sort_keys=True)
    target.write_text(payload, encoding="utf-8")
    return target


def write_failure(out_dir: Path, message: str) -> Path:
    """A parseable answer for the case where the detonation could not run."""
    return write_result(
        out_dir,
        DetonationOutput(
            status="failed",
            error=message[:1024],
            isolation_self_report=self_report_kernel(),
        ),
    )


def _record_artifact(out_dir: Path, name: str, kind: str, data: bytes) -> dict[str, Any]:
    """Write one artifact and describe it.

    The digest is computed over exactly the bytes written. The supervisor
    recomputes it rather than believing this one — see
    :class:`ilip.supervisor.collector.CollectedArtifact` — so the value here is
    a claim that can be checked, which is the only kind worth sending.
    """
    (out_dir / name).write_bytes(data)
    return {
        "name": name,
        "kind": kind,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }


async def detonate(
    descriptor: JobDescriptor,
    caps: CapsProfile,
    out_dir: Path,
    *,
    proxy_url: str | None = None,
) -> DetonationOutput:
    """Load one URL under caps and record what happened.

    M5 captures the structural evidence — the redirect chain, the final URL, the
    title, the console, a screenshot, a DOM snapshot. M6 adds the behavioural
    detectors on top of the same capture; the split is deliberate, because the
    containment this milestone proves has to hold before anything deliberately
    hostile is fed to it.
    """
    from playwright.async_api import (
        async_playwright,
    )

    output = DetonationOutput(isolation_self_report=self_report_kernel())
    deadline = time.monotonic() + caps.page_timeout_seconds * caps.max_page_loads

    launch_args = [
        # See the module docstring: the container is the sandbox.
        "--no-sandbox",
        "--disable-dev-shm-usage",
        # No crash reporting, no variations service, no component updates: every
        # one of them is an outbound connection this platform did not ask for,
        # and the gateway would refuse them anyway. Refusing them here keeps the
        # connection log about the page under analysis.
        "--disable-background-networking",
        "--disable-breakpad",
        "--disable-component-update",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
    ]

    proxy = {"server": proxy_url} if proxy_url else None
    if proxy is not None and descriptor.egress_token:
        # Basic is the only proxy authentication Chromium performs. The username
        # is a label; the token is the password. See `_basic_password` in
        # ilip.egress.proxy for the other half.
        proxy["username"] = "ilip"
        proxy["password"] = descriptor.egress_token

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(args=launch_args, proxy=proxy)
        try:
            context = await browser.new_context(
                ignore_https_errors=True,
                accept_downloads=False,
            )
            page = await context.new_page()

            def _on_console(message: Any) -> None:
                if len(output.console_lines) < caps.max_console_lines:
                    output.console_lines.append(f"{message.type}: {message.text}"[:2048])

            page.on("console", _on_console)

            def _on_response(response: Any) -> None:
                if (
                    300 <= response.status < 400
                    and len(output.redirect_chain) <= caps.max_redirects
                ):
                    output.redirect_chain.append(
                        {"url": response.url[:2048], "status": response.status}
                    )

            page.on("response", _on_response)

            # A dialog left unanswered blocks the page forever, and "forever" is
            # bounded only by the supervisor's kill. Dismissing is the one
            # interaction M5 performs.
            page.on("dialog", lambda dialog: dialog.dismiss())

            try:
                response = await page.goto(
                    descriptor.url,
                    timeout=caps.page_timeout_seconds * 1000,
                    wait_until="domcontentloaded",
                )
                if response is not None and not output.redirect_chain:
                    output.redirect_chain.append(
                        {"url": response.url[:2048], "status": response.status}
                    )
                output.status = "complete"
            except Exception as exc:
                # A page that refuses to load is a finding, not a crash. The
                # exception type is recorded; the message is not, because a
                # Playwright error message can carry the page's own text.
                output.status = "failed"
                output.error = type(exc).__name__

            output.final_url = (page.url or descriptor.url)[:2048]
            try:
                output.page_title = (await page.title())[:512]
            except Exception:
                output.page_title = ""

            if time.monotonic() < deadline:
                await _capture(page, out_dir, caps, output)

            await context.close()
        finally:
            await browser.close()
    return output


async def _capture(
    page: Any, out_dir: Path, caps: CapsProfile, output: DetonationOutput
) -> None:
    """Screenshot and DOM snapshot, each individually survivable.

    Wrapped separately because a page can break either one on its own — an
    enormous canvas defeats the screenshot, a detached document defeats the
    serialiser — and losing one piece of evidence should not cost the other.
    """
    # Suppressed rather than logged, deliberately. This runs inside the sandbox,
    # where an exception message is attacker-influenced text and the local log is
    # not a channel the control plane reads. What the supervisor observes is the
    # *absence* of the artifact, and that is the signal worth having.
    if caps.max_screenshots > 0:
        with contextlib.suppress(Exception):
            shot = await page.screenshot(type="png", full_page=False, timeout=10_000)
            output.artifacts.append(
                _record_artifact(out_dir, _SCREENSHOT_NAME.format(index=0), "screenshot", shot)
            )
    with contextlib.suppress(Exception):
        html = await page.content()
        data = html.encode("utf-8", "replace")[: caps.max_response_bytes]
        output.artifacts.append(_record_artifact(out_dir, _DOM_NAME, "dom", data))


def job_paths_from_env() -> tuple[Path, Path]:
    """Where the job file and the out directory are, per the launch environment.

    Defaults match :mod:`ilip.supervisor.runner`'s mount points so the sandbox
    works with no configuration at all, which is the only configuration it can
    be trusted to have.
    """
    job_dir = Path(os.environ.get("ILIP_JOB_DIR", "/job"))
    out_dir = Path(os.environ.get("ILIP_OUT_DIR", "/out"))
    return job_dir, out_dir
