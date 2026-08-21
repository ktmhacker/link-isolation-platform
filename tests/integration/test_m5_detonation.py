"""Milestone 5 against a real sandbox — SR-DET-01…15, SR-SUP-01…11.

These are the assertions MILESTONES.md names, and the phrase that decides how the
file is written is **"executed from inside the sandbox"**:

    Escape-surface assertions pass when executed from inside the sandbox: no
    secret-shaped env values, no `/var/run/secrets/**`, metadata IP
    unreachable, `capsh --print` shows no capabilities, rootfs writes fail.

So nothing here inspects the container from outside and concludes it is
contained. Every escape-surface test launches the **real detonation image**,
under the **real** :meth:`SandboxSpec.docker_argv`, with a probe as its command,
and reads what the probe found. `docker inspect` would report the flags we
passed; only the probe reports what the kernel did with them, and those are
different claims — the unit suite in ``tests/security`` already pins the first.

Capabilities are read from ``/proc/self/status`` rather than with ``capsh``. The
requirement names ``capsh --print`` as *a* method; the image does not ship
libcap-bin and adding a package to the assume-breach container so that a test can
run is precisely the wrong trade. ``CapEff`` is the same fact from the kernel's
own accounting.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import textwrap
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ilip.detonation.caps import STANDARD
from ilip.supervisor.isolation import IsolationClass, IsolationUnavailable
from ilip.supervisor.runner import DockerCliRunner, SandboxSpec
from ilip.supervisor.service import Supervisor, SupervisorConfig

pytestmark = pytest.mark.integration

DETONATION_IMAGE = "ilip-detonation:local"
DETONATION_NETWORK = "ilip_detonation"
GATEWAY_PROXY = "http://172.28.240.10:8888"
FIXTURE = "http://fixture-site:8080"


def _image_present() -> bool:
    if shutil.which("docker") is None:
        return False
    result = subprocess.run(
        ["docker", "image", "inspect", DETONATION_IMAGE],
        capture_output=True,
        check=False,
    )
    return result.returncode == 0


def _daemon_shares_the_host_filesystem() -> bool:
    """Whether the daemon can bind-mount a path this process created.

    Not a test-harness detail — it is a **deployment constraint of the courier
    design**. SPEC.md §3.2 replaces the network path with a shared directory, so
    the supervisor and the daemon must agree about what a path means. They do on
    an ordinary Linux dockerd, which shares the host's filesystem. They do not
    under Docker Desktop, whose daemon runs inside a VM that sees only the
    directories Desktop has been configured to share — a bind mount of an
    unshared path fails with "bind source path does not exist" even though the
    path plainly exists on the host.

    Checked once, so the suite says *that* rather than failing sixteen times
    with a message about a missing directory.
    """
    if shutil.which("docker") is None:
        return False
    probe = Path("/tmp/ilip-mount-probe")
    probe.mkdir(parents=True, exist_ok=True)
    marker = probe / "marker"
    marker.write_text("ok")
    # Modes are explicit because the check runs as the sandbox uid. Under a
    # restrictive umask the marker is 0600 and uid 10001 cannot read it, which
    # would report "the daemon cannot bind-mount" for a permissions problem
    # entirely of the probe's own making.
    probe.chmod(0o755)
    marker.chmod(0o644)
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--mount",
            f"type=bind,source={probe},target=/probe,readonly",
            DETONATION_IMAGE,
            "cat",
            "/probe/marker",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return result.returncode == 0 and "ok" in result.stdout


requires_image = pytest.mark.skipif(
    not _image_present(),
    reason=f"{DETONATION_IMAGE} is not built; run 'make build-detonation'",
)

requires_shared_filesystem = pytest.mark.skipif(
    _image_present() and not _daemon_shares_the_host_filesystem(),
    reason=(
        "the Docker daemon cannot bind-mount host paths (Docker Desktop runs its "
        "daemon in a VM). The supervisor's courier channel requires a daemon that "
        "shares the host filesystem: run against the system daemon with "
        "DOCKER_CONTEXT=default, or point COMPOSE_JOB_ROOT_HOST at a directory "
        "Docker Desktop shares."
    ),
)


@pytest.fixture
def job_dirs(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Path, Path]]:
    """A job root the *daemon* can also see.

    Under /tmp rather than pytest's default base so the path exists identically
    on the host, which is what `--mount source=` resolves against. The supervisor
    runs on the host in this suite, so local and host views coincide — the two
    genuinely differ only when the supervisor is containerised, which is what
    ``ilip.supervisor.jobdir`` exists to keep straight.
    """
    root = Path("/tmp/ilip-test-jobs") / uuid.uuid4().hex[:8]
    job = root / "in"
    out = root / "out"
    job.mkdir(parents=True)
    out.mkdir(parents=True)
    out.chmod(0o777)
    yield job, out
    shutil.rmtree(root, ignore_errors=True)


def run_probe(
    script: str, job_dirs: tuple[Path, Path], **spec_kwargs: object
) -> dict[str, Any]:
    """Run a Python probe inside a sandbox launched with the production flags.

    The probe prints one JSON object; anything else it writes is noise from the
    runtime and is ignored. Returning the parsed object rather than the raw
    output keeps the assertions about findings rather than about text.
    """
    job_dir, out_dir = job_dirs
    spec = SandboxSpec(
        image=DETONATION_IMAGE,
        job_dir=job_dir,
        out_dir=out_dir,
        container_name=f"ilip-probe-{uuid.uuid4().hex[:10]}",
        network=DETONATION_NETWORK,
        command=("python", "-c", textwrap.dedent(script)),
        **spec_kwargs,  # type: ignore[arg-type]
    )
    argv = spec.docker_argv()
    # Foreground here rather than through DockerCliRunner: the probe's *stdout*
    # is the result, and the runner is built to return an exit code and tear the
    # container down. The flags under test are identical because they come from
    # the same `docker_argv`.
    argv.remove("--detach")
    completed = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=120)
    subprocess.run(
        ["docker", "rm", "--force", spec.container_name], capture_output=True, check=False
    )
    for line in reversed(completed.stdout.splitlines()):
        if line.startswith("{"):
            parsed: dict[str, Any] = json.loads(line)
            return parsed
    pytest.fail(
        f"probe produced no JSON.\nstdout: {completed.stdout[-2000:]}\n"
        f"stderr: {completed.stderr[-2000:]}"
    )


# ---------------------------------------------------------------------------
# SR-DET-01: zero secrets in the zone
# ---------------------------------------------------------------------------


@requires_image
@requires_shared_filesystem
class TestTheSandboxHoldsNoCredentials:
    """SR-DET-01. The requirement names its own method: execute inside the built
    image and assert the environment, the filesystem, and the metadata route."""

    def test_no_secret_shaped_value_is_in_the_environment(
        self, job_dirs: tuple[Path, Path]
    ) -> None:
        found = run_probe(
            """
            import json, os, re
            # Shape rather than name: a credential added under a new name is the
            # realistic failure, and a deny-list of known names would miss it.
            suspicious = re.compile(
                r"(secret|passwd|password|token|api[-_]?key|credential|dsn|"
                r"private[-_]?key|BEGIN [A-Z ]*PRIVATE KEY)", re.I
            )
            hits = {}
            for key, value in os.environ.items():
                if suspicious.search(key) or suspicious.search(value):
                    hits[key] = value[:40]
                # A long high-entropy value with no vowels is what a generated
                # key looks like even when nothing in its name says so.
                elif len(value) >= 32 and not re.search(r"[aeiou/. ]", value):
                    hits[key] = "<high-entropy>"
            print(json.dumps({"env": dict(os.environ), "hits": hits}))
            """,
            job_dirs,
        )
        assert found["hits"] == {}, f"secret-shaped environment values: {found['hits']}"

    def test_the_environment_is_only_the_paths_the_sandbox_needs(
        self, job_dirs: tuple[Path, Path]
    ) -> None:
        found = run_probe(
            """
            import json, os
            print(json.dumps({"env": sorted(os.environ)}))
            """,
            job_dirs,
        )
        # PATH and the container runtime's own additions are expected; what must
        # not appear is any ILIP_* variable other than the two path pointers.
        ilip_vars = {name for name in found["env"] if name.startswith("ILIP_")}
        assert ilip_vars <= {
            "ILIP_JOB_DIR",
            "ILIP_OUT_DIR",
            "ILIP_BUILD_SHA",
            "ILIP_BUILD_TIME",
            "ILIP_EGRESS_PROXY_URL",
        }, f"unexpected ILIP_* in the sandbox: {ilip_vars}"

    def test_there_is_no_service_account_token(self, job_dirs: tuple[Path, Path]) -> None:
        """`/var/run/secrets/**` is where Kubernetes and Docker swarm put them.
        Absent here, and absent by construction: nothing mounts it."""
        found = run_probe(
            """
            import json, os
            paths = []
            for root in ("/var/run/secrets", "/run/secrets", "/var/run/kubernetes"):
                if os.path.exists(root):
                    for base, _dirs, files in os.walk(root):
                        paths += [os.path.join(base, f) for f in files]
            print(json.dumps({"secret_files": paths}))
            """,
            job_dirs,
        )
        assert found["secret_files"] == []

    def test_the_docker_socket_is_not_present(self, job_dirs: tuple[Path, Path]) -> None:
        """SR-DET-11 from the inside. If this fails, every other control in this
        file is decorative."""
        found = run_probe(
            """
            import json, os
            print(json.dumps({
                "sockets": [p for p in
                    ("/var/run/docker.sock", "/run/docker.sock", "/var/run/containerd/containerd.sock")
                    if os.path.exists(p)]
            }))
            """,
            job_dirs,
        )
        assert found["sockets"] == []


# ---------------------------------------------------------------------------
# SR-DET-03, 04, 05: non-root, read-only rootfs, no capabilities, no-new-privs
# ---------------------------------------------------------------------------


@requires_image
@requires_shared_filesystem
class TestTheKernelAppliedTheHardening:
    def test_it_runs_as_a_non_root_uid(self, job_dirs: tuple[Path, Path]) -> None:
        found = run_probe(
            """
            import json, os
            print(json.dumps({"uid": os.getuid(), "gid": os.getgid(), "euid": os.geteuid()}))
            """,
            job_dirs,
        )
        assert found["uid"] == 10001
        assert found["euid"] == 10001
        assert found["gid"] == 10001

    def test_no_capability_is_held(self, job_dirs: tuple[Path, Path]) -> None:
        """SR-DET-04, read out of the kernel's own accounting rather than taken
        on trust from the flag we passed."""
        found = run_probe(
            """
            import json
            caps = {}
            for line in open("/proc/self/status"):
                if line.startswith("Cap"):
                    name, _, value = line.partition(":")
                    caps[name.strip()] = value.strip()
            print(json.dumps({"caps": caps}))
            """,
            job_dirs,
        )
        caps = found["caps"]
        assert caps["CapEff"] == "0000000000000000", f"effective capabilities held: {caps}"
        assert caps["CapPrm"] == "0000000000000000"
        assert caps["CapBnd"] == "0000000000000000", (
            "the bounding set is not empty, so a setuid binary could still "
            f"acquire a capability: {caps}"
        )

    def test_no_new_privileges_is_set(self, job_dirs: tuple[Path, Path]) -> None:
        """SR-DET-05, from `/proc/self/status`. With this set, no execve can
        gain privilege — which is what makes the empty bounding set stick."""
        found = run_probe(
            """
            import json
            flag = None
            for line in open("/proc/self/status"):
                if line.startswith("NoNewPrivs"):
                    flag = line.split(":")[1].strip()
            print(json.dumps({"no_new_privs": flag}))
            """,
            job_dirs,
        )
        assert found["no_new_privs"] == "1"

    def test_seccomp_is_filtering(self, job_dirs: tuple[Path, Path]) -> None:
        """SR-DET-10. `Seccomp: 2` is filter mode; 0 would be unconfined, which
        is the realistic regression — somebody adds `seccomp=unconfined` to make
        something work."""
        found = run_probe(
            """
            import json
            mode = None
            for line in open("/proc/self/status"):
                if line.startswith("Seccomp:"):
                    mode = line.split(":")[1].strip()
            print(json.dumps({"seccomp": mode}))
            """,
            job_dirs,
        )
        assert found["seccomp"] == "2", "seccomp is not in filter mode"

    def test_the_root_filesystem_is_not_writable(self, job_dirs: tuple[Path, Path]) -> None:
        """SR-DET-03's second half, asserted by attempting the write rather than
        by reading a mount flag."""
        found = run_probe(
            """
            import json
            results = {}
            for path in ("/evidence-of-escape", "/etc/passwd", "/usr/bin/x", "/srv/x"):
                try:
                    with open(path, "wb") as handle:
                        handle.write(b"x")
                    results[path] = "WROTE"
                except OSError as exc:
                    results[path] = type(exc).__name__
            print(json.dumps({"writes": results}))
            """,
            job_dirs,
        )
        assert "WROTE" not in found["writes"].values(), found["writes"]

    def test_the_tmpfs_is_writable_but_not_executable(
        self, job_dirs: tuple[Path, Path]
    ) -> None:
        """SR-DET-08 and the mount half of SR-DET-15: the sandbox needs somewhere
        to write, and a download written there must not be runnable."""
        found = run_probe(
            """
            import json, os, subprocess
            script = "/tmp/probe.sh"
            with open(script, "w") as handle:
                handle.write("#!/bin/sh\\necho ran\\n")
            os.chmod(script, 0o755)
            try:
                subprocess.run([script], capture_output=True, check=True, timeout=5)
                executed = True
            except Exception as exc:
                executed = type(exc).__name__
            print(json.dumps({"wrote_tmp": os.path.exists(script), "executed": executed}))
            """,
            job_dirs,
        )
        assert found["wrote_tmp"] is True, "the sandbox cannot write to its own tmpfs"
        assert found["executed"] is not True, "noexec is not enforced on /tmp"


# ---------------------------------------------------------------------------
# SR-DET-11 and SR-EGW-01 from inside: nothing routable but the gateway
# ---------------------------------------------------------------------------


@requires_image
@requires_shared_filesystem
class TestTheSandboxCannotReachTheControlPlane:
    """The topology claim, re-asserted from the container that will actually run
    hostile code rather than from the M4 `probe` stand-in."""

    def test_no_control_plane_service_is_reachable(self, job_dirs: tuple[Path, Path]) -> None:
        found = run_probe(
            """
            import json, socket
            targets = [("postgres",5432),("redis",6379),("minio",9000),("api",8000)]
            out = {}
            for host, port in targets:
                try:
                    socket.create_connection((host, port), timeout=3).close()
                    out[host] = "CONNECTED"
                except socket.gaierror:
                    out[host] = "unresolvable"
                except OSError as exc:
                    out[host] = type(exc).__name__
            print(json.dumps({"targets": out}))
            """,
            job_dirs,
        )
        assert "CONNECTED" not in found["targets"].values(), found["targets"]

    def test_the_metadata_service_is_unreachable(self, job_dirs: tuple[Path, Path]) -> None:
        """The single highest-value SSRF target there is: reaching it returns
        role credentials for the host the request came from."""
        found = run_probe(
            """
            import json, socket
            out = {}
            for host, port in (("169.254.169.254",80),("169.254.170.2",80),("100.100.100.200",80)):
                try:
                    socket.create_connection((host, port), timeout=3).close()
                    out[host] = "CONNECTED"
                except OSError as exc:
                    out[host] = type(exc).__name__
            print(json.dumps({"metadata": out}))
            """,
            job_dirs,
        )
        assert "CONNECTED" not in found["metadata"].values(), found["metadata"]

    def test_the_internet_is_unreachable_except_through_the_gateway(
        self, job_dirs: tuple[Path, Path]
    ) -> None:
        found = run_probe(
            """
            import json, socket
            out = {}
            for label, host, port in (("public","1.1.1.1",443),("gateway","172.28.240.10",8888)):
                try:
                    socket.create_connection((host, port), timeout=3).close()
                    out[label] = "CONNECTED"
                except OSError as exc:
                    out[label] = type(exc).__name__
            print(json.dumps({"routes": out}))
            """,
            job_dirs,
        )
        assert found["routes"]["public"] != "CONNECTED"
        assert found["routes"]["gateway"] == "CONNECTED", (
            "the sandbox cannot reach the gateway, so it has no route out at all"
        )


# ---------------------------------------------------------------------------
# SR-DET-06: resource limits
# ---------------------------------------------------------------------------


@requires_image
@requires_shared_filesystem
class TestResourceLimitsHold:
    def test_the_pid_limit_contains_a_fork_bomb(self, job_dirs: tuple[Path, Path]) -> None:
        """The job fails cleanly rather than taking the host with it."""
        found = run_probe(
            """
            import json, os
            spawned = 0
            try:
                for _ in range(2000):
                    pid = os.fork()
                    if pid == 0:
                        os._exit(0)
                    spawned += 1
            except OSError as exc:
                print(json.dumps({"spawned": spawned, "stopped_by": type(exc).__name__}))
            else:
                print(json.dumps({"spawned": spawned, "stopped_by": None}))
            """,
            job_dirs,
            pids_limit=64,
        )
        assert found["stopped_by"] == "BlockingIOError" or found["spawned"] < 2000, found

    def test_the_memory_limit_is_visible_to_the_cgroup(
        self, job_dirs: tuple[Path, Path]
    ) -> None:
        found = run_probe(
            """
            import json, os
            limit = None
            for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
                if os.path.exists(path):
                    limit = open(path).read().strip()
                    break
            print(json.dumps({"memory_max": limit}))
            """,
            job_dirs,
            memory="256m",
        )
        assert found["memory_max"] not in (None, "max"), found
        assert int(found["memory_max"]) <= 256 * 1024 * 1024


# ---------------------------------------------------------------------------
# SR-DET-07: the external kill
# ---------------------------------------------------------------------------


@requires_image
@requires_shared_filesystem
class TestTheExternalTimeoutKills:
    async def test_a_container_that_never_exits_is_destroyed(
        self, job_dirs: tuple[Path, Path], tmp_path: Path
    ) -> None:
        """SR-DET-07 with a real container: the command blocks forever, and the
        supervisor's clock ends it anyway."""
        job_dir, out_dir = job_dirs
        spec = SandboxSpec(
            image=DETONATION_IMAGE,
            job_dir=job_dir,
            out_dir=out_dir,
            container_name=f"ilip-hang-{uuid.uuid4().hex[:10]}",
            network=DETONATION_NETWORK,
            command=("python", "-c", "import time\nwhile True: time.sleep(3600)"),
        )
        runner = DockerCliRunner()

        outcome = await runner.run(spec, timeout_seconds=10)

        assert outcome.timed_out is True
        assert outcome.succeeded is False
        # And it is *gone*, not merely stopped.
        remaining = subprocess.run(
            ["docker", "ps", "-a", "--filter", f"name={spec.container_name}", "-q"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert remaining.stdout.strip() == "", "the container survived its own teardown"


# ---------------------------------------------------------------------------
# SR-DET-12, SR-DET-13, SR-SUP-*: a real detonation end to end
# ---------------------------------------------------------------------------


def supervisor_for(root: Path, **overrides: object) -> Supervisor:
    config = SupervisorConfig(
        image=DETONATION_IMAGE,
        network=DETONATION_NETWORK,
        job_root=root,
        job_root_host=root,
        timeout_seconds=120.0,
        egress_proxy_url=GATEWAY_PROXY,
        **overrides,  # type: ignore[arg-type]
    )
    return Supervisor(config, DockerCliRunner())


@pytest.fixture(scope="module")
def token_secret() -> str:
    """The signing key the running gateway was given.

    Read from `.env` rather than from this process's environment. Compose
    interpolates `.env` into the containers, but nothing exports it to a shell
    running pytest — so an environment lookup skips these tests even under
    `make test-integration`, which is a silent hole exactly where the end-to-end
    proof lives. The M4 suite reads it the same way.
    """
    from .conftest import env_value

    secret = env_value("EGRESS_TOKEN_SECRET")
    if not secret:
        pytest.fail("EGRESS_TOKEN_SECRET is not in .env — run 'make dev-env'")
    return secret


@pytest.fixture
def supervisor_root() -> Iterator[Path]:
    root = Path("/tmp/ilip-test-jobs") / uuid.uuid4().hex[:8]
    root.mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


@requires_image
@requires_shared_filesystem
class TestARealDetonation:
    async def test_a_benign_page_produces_a_validated_bound_record(
        self, supervisor_root: Path, token_secret: str
    ) -> None:
        """The end-to-end shape: the sandbox loads a page through the gateway,
        writes a result, and the supervisor validates it and binds it to the job
        it launched."""

        supervisor = supervisor_for(supervisor_root, egress_token_secret=token_secret)
        record = await supervisor.detonate(
            submission_id="m5-sub-1", url=f"{FIXTURE}/page", trace_id="m5-trace"
        )

        assert record.submission_id == "m5-sub-1"
        assert record.trace_id == "m5-trace"
        assert record.rejection is None, f"result rejected: {record.rejection}"
        assert record.status == "complete", record.error
        assert record.collected is not None

        # **The page has to have actually loaded**, not merely been attempted.
        # `status == "complete"` means the agent finished its pass; a sandbox
        # that navigated to a 403 from the gateway reports exactly that, and an
        # earlier version of this test passed for a week's worth of runs while
        # every detonation was being refused proxy authentication. Assert the
        # evidence a successful load produces.
        chain = record.collected.result.redirect_chain
        assert chain, "no navigation was recorded at all"
        assert chain[-1][1] == 200, f"the page did not load: {chain}"
        assert record.collected.artifacts, "a loaded page produced no artifacts"
        kinds = {artifact.kind for artifact in record.collected.artifacts}
        assert "dom" in kinds, f"no DOM snapshot was captured: {kinds}"
        # SR-DET-13 on every bundle.
        assert record.isolation.isolation_class is IsolationClass.standard_hardened
        assert record.isolation.runtime_name

    async def test_the_job_directory_does_not_outlive_the_job(
        self, supervisor_root: Path, token_secret: str
    ) -> None:
        supervisor = supervisor_for(supervisor_root, egress_token_secret=token_secret)
        await supervisor.detonate(
            submission_id="m5-sub-2", url=f"{FIXTURE}/page", trace_id="m5-trace"
        )
        assert list(supervisor_root.iterdir()) == []

    async def test_state_planted_in_one_detonation_is_absent_from_the_next(
        self, supervisor_root: Path, token_secret: str
    ) -> None:
        """SR-DET-12, the named acceptance case. The fixture plants a cookie and
        a localStorage entry; the second run reports both as absent, which proves
        a fresh *profile* rather than merely a fresh container."""
        supervisor = supervisor_for(supervisor_root, egress_token_secret=token_secret)

        planted = await supervisor.detonate(
            submission_id="m5-plant", url=f"{FIXTURE}/set-state", trace_id="m5-trace"
        )
        assert planted.status == "complete", planted.error

        second = await supervisor.detonate(
            submission_id="m5-read", url=f"{FIXTURE}/read-state", trace_id="m5-trace"
        )
        assert second.status == "complete", second.error
        assert second.collected is not None
        title = second.collected.result.page_title
        assert "cookie=no" in title, f"a cookie survived into the next detonation: {title!r}"
        assert "storage=no" in title, f"localStorage survived: {title!r}"


@requires_image
@requires_shared_filesystem
class TestMinimumIsolationFailsClosedOnThisHost:
    """SR-DET-14's named case, run against the actual runtime of this host."""

    async def test_requiring_gvisor_on_a_runc_host_rejects_the_job(
        self, supervisor_root: Path
    ) -> None:
        supervisor = supervisor_for(supervisor_root, min_isolation_class=IsolationClass.gvisor)
        runtime = subprocess.run(
            ["docker", "info", "--format", "{{.DefaultRuntime}}"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if runtime in {"runsc", "runsc-kvm"}:
            pytest.skip("this host runs gVisor, so the minimum is met")

        with pytest.raises(IsolationUnavailable) as caught:
            await supervisor.detonate(
                submission_id="m5-iso", url=f"{FIXTURE}/page", trace_id="m5-trace"
            )
        assert "gvisor" in str(caught.value)
        # And it did not quietly run anyway.
        assert list(supervisor_root.iterdir()) == []


@requires_image
@requires_shared_filesystem
class TestTheCapsAreTheSupervisorsToChoose:
    async def test_an_unknown_caps_profile_is_refused_without_launching(
        self, supervisor_root: Path
    ) -> None:
        supervisor = supervisor_for(supervisor_root)
        record = await supervisor.detonate(
            submission_id="m5-caps",
            url=f"{FIXTURE}/page",
            trace_id="m5-trace",
            caps_profile="generous",
        )
        assert record.status == "failed"
        assert record.job_id == ""
        assert "no such caps profile" in (record.error or "")

    def test_the_standard_profile_is_what_the_sandbox_runs_under(self) -> None:
        assert STANDARD.name == "standard"
