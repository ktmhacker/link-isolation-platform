"""SR-DET-01, 03, 04, 05, 08, 10, 11 — the launch flags are the containment.

Asserted against :meth:`ilip.supervisor.runner.SandboxSpec.docker_argv` rather
than against a running container, deliberately. A hardening flag proven only by
an integration test is a flag that is unproven on every machine without a Docker
daemon — which includes the fast CI loop and every laptop mid-refactor, i.e.
exactly the situations in which somebody removes one. The integration suite then
confirms the same flags reached the kernel by reading ``/proc`` from inside the
sandbox; "we passed the flag" and "the kernel applied it" are different claims
and both are worth having.

The tests assert on **default** specs wherever the requirement is about a
default. A hardened configuration that a deployment happens to supply is one
Compose edit away from being absent; a hardened default has to be actively
undone.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ilip.supervisor.runner import JOB_MOUNT_PATH, OUT_MOUNT_PATH, SandboxSpec

pytestmark = pytest.mark.security


@pytest.fixture
def spec(tmp_path: Path) -> SandboxSpec:
    return SandboxSpec(
        image="ilip-detonation:local",
        job_dir=tmp_path / "in",
        out_dir=tmp_path / "out",
        container_name="ilip-det-abc",
        network="ilip_detonation",
    )


def pairs(argv: list[str]) -> list[tuple[str, str]]:
    """Flag/value pairs, so `--cap-drop ALL` can be asserted as a unit rather
    than as two strings that happen to both be present."""
    found = []
    for index, token in enumerate(argv[:-1]):
        if token.startswith("--"):
            found.append((token, argv[index + 1]))
    return found


class TestNonRootAndReadOnly:
    """SR-DET-03: non-root user, read-only root filesystem."""

    def test_the_container_runs_as_a_non_root_uid(self, spec: SandboxSpec) -> None:
        assert ("--user", "10001:10001") in pairs(spec.docker_argv())

    def test_the_default_user_is_not_root(self) -> None:
        """Pinned on the dataclass default, not on a spec a test constructed."""
        assert SandboxSpec.__dataclass_fields__["user"].default == "10001:10001"
        assert not SandboxSpec.__dataclass_fields__["user"].default.startswith("0:")

    def test_the_root_filesystem_is_read_only(self, spec: SandboxSpec) -> None:
        assert "--read-only" in spec.docker_argv()


class TestEveryCapabilityIsDropped:
    """SR-DET-04: `--cap-drop=ALL`; none added."""

    def test_all_capabilities_are_dropped(self, spec: SandboxSpec) -> None:
        assert ("--cap-drop", "ALL") in pairs(spec.docker_argv())

    def test_no_capability_is_added_back(self, spec: SandboxSpec) -> None:
        """The M4 gateway needs four capabilities during start-up and gives them
        up; the sandbox needs none and is given none. Any `--cap-add` here would
        be a change of security posture, so the test refuses the flag outright
        rather than checking which capability it names."""
        assert "--cap-add" not in spec.docker_argv()

    def test_the_container_is_not_privileged(self, spec: SandboxSpec) -> None:
        assert "--privileged" not in spec.docker_argv()


class TestNoNewPrivileges:
    """SR-DET-05."""

    def test_no_new_privileges_is_set(self, spec: SandboxSpec) -> None:
        assert ("--security-opt", "no-new-privileges:true") in pairs(spec.docker_argv())


class TestResourceLimits:
    """SR-DET-06: memory, CPU and PID limits per detonation."""

    def test_memory_cpu_and_pids_are_all_capped(self, spec: SandboxSpec) -> None:
        flags = dict(pairs(spec.docker_argv()))
        assert flags["--memory"] == "1g"
        assert flags["--cpus"] == "1.0"
        assert flags["--pids-limit"] == "256"

    def test_swap_is_capped_to_memory(self, spec: SandboxSpec) -> None:
        """Without this, a memory balloon exceeds the cap by paging and the
        memory limit quietly becomes a disk-fill instead."""
        flags = dict(pairs(spec.docker_argv()))
        assert flags["--memory-swap"] == flags["--memory"]


class TestWritableSpaceIsTmpfsAndNoexec:
    """SR-DET-08, and the mount half of SR-DET-15."""

    def test_tmp_is_a_size_limited_tmpfs(self, spec: SandboxSpec) -> None:
        tmpfs = dict(pairs(spec.docker_argv()))["--tmpfs"]
        assert tmpfs.startswith("/tmp:")
        assert "size=256m" in tmpfs

    @pytest.mark.parametrize("flag", ["noexec", "nosuid", "nodev"])
    def test_the_tmpfs_forbids_execution_setuid_and_devices(
        self, spec: SandboxSpec, flag: str
    ) -> None:
        """`noexec` is the one that matters most: a download written to the only
        writable filesystem in the container cannot then be run from it, which is
        SR-DET-15 enforced by the mount rather than by intention."""
        assert flag in dict(pairs(spec.docker_argv()))["--tmpfs"]

    def test_there_is_no_persistent_volume(self, spec: SandboxSpec) -> None:
        argv = spec.docker_argv()
        assert "--volume" not in argv
        assert "-v" not in argv


class TestTheOnlyMountsAreTheJobChannel:
    """SPEC.md §3.2 replaces the network path with a directory. That directory,
    and nothing else, is what the sandbox shares with the control plane."""

    def test_exactly_two_mounts(self, spec: SandboxSpec) -> None:
        mounts = [value for flag, value in pairs(spec.docker_argv()) if flag == "--mount"]
        assert len(mounts) == 2

    def test_the_job_descriptor_is_mounted_read_only(self, spec: SandboxSpec) -> None:
        """A sandbox that can rewrite its own job can change the caps it claims
        to have run under and the submission it claims to be."""
        mounts = [value for flag, value in pairs(spec.docker_argv()) if flag == "--mount"]
        job_mount = next(m for m in mounts if f"target={JOB_MOUNT_PATH}" in m)
        assert "readonly" in job_mount

    def test_the_out_directory_is_writable(self, spec: SandboxSpec) -> None:
        mounts = [value for flag, value in pairs(spec.docker_argv()) if flag == "--mount"]
        out_mount = next(m for m in mounts if f"target={OUT_MOUNT_PATH}" in m)
        assert "readonly" not in out_mount

    def test_no_host_path_outside_the_job_directory_is_mounted(
        self, spec: SandboxSpec, tmp_path: Path
    ) -> None:
        mounts = [value for flag, value in pairs(spec.docker_argv()) if flag == "--mount"]
        for mount in mounts:
            source = mount.split("source=")[1].split(",")[0]
            assert Path(source).is_relative_to(tmp_path)


class TestNoDockerSocketAndNoHostNamespaces:
    """SR-DET-11. The requirement most worth a blunt test: if the sandbox has the
    Docker socket, every other control in this file is decorative."""

    @pytest.mark.parametrize(
        "forbidden",
        ["/var/run/docker.sock", "docker.sock", "/run/docker.sock"],
    )
    def test_the_docker_socket_is_never_mounted(
        self, spec: SandboxSpec, forbidden: str
    ) -> None:
        assert forbidden not in " ".join(spec.docker_argv())

    @pytest.mark.parametrize(
        ("flag", "value"),
        [("--network", "host"), ("--pid", "host"), ("--ipc", "host"), ("--uts", "host")],
    )
    def test_no_host_namespace_is_shared(
        self, spec: SandboxSpec, flag: str, value: str
    ) -> None:
        assert (flag, value) not in pairs(spec.docker_argv())

    def test_the_ipc_namespace_is_private(self, spec: SandboxSpec) -> None:
        """Stated rather than left to the daemon default, so a daemon configured
        otherwise cannot weaken this silently."""
        assert ("--ipc", "private") in pairs(spec.docker_argv())

    def test_the_network_is_the_detonation_network(self, spec: SandboxSpec) -> None:
        assert ("--network", "ilip_detonation") in pairs(spec.docker_argv())


class TestSeccomp:
    """SR-DET-10: a profile MUST be applied; the daemon default is the minimum."""

    def test_seccomp_is_never_disabled(self, spec: SandboxSpec) -> None:
        """The realistic failure is not a missing profile but an explicit
        `seccomp=unconfined` added to make something work."""
        joined = " ".join(spec.docker_argv())
        assert "seccomp=unconfined" not in joined
        assert "unconfined" not in joined

    def test_a_configured_profile_is_passed_through(self, tmp_path: Path) -> None:
        spec = SandboxSpec(
            image="i",
            job_dir=tmp_path,
            out_dir=tmp_path,
            container_name="c",
            network="n",
            seccomp_profile="/etc/ilip/seccomp.json",
        )
        assert ("--security-opt", "seccomp=/etc/ilip/seccomp.json") in pairs(spec.docker_argv())


class TestTheSandboxHoldsNoSecrets:
    """SR-DET-01, asserted over the *whole* environment the container receives
    rather than over what the supervisor happened to add to it."""

    def test_the_environment_is_exactly_the_paths_it_needs(self, spec: SandboxSpec) -> None:
        assert set(spec.environment()) == {
            "ILIP_JOB_DIR",
            "ILIP_OUT_DIR",
            "HOME",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
        }

    @pytest.mark.parametrize(
        "forbidden",
        [
            "ILIP_POSTGRES_DSN",
            "ILIP_REDIS_URL",
            "ILIP_MINIO_ACCESS_KEY",
            "ILIP_MINIO_SECRET_KEY",
            "ILIP_EGRESS_TOKEN_SECRET",
            "ILIP_SESSION_SECRET",
            "ILIP_OIDC_CLIENT_SECRET",
            "AWS_SECRET_ACCESS_KEY",
        ],
    )
    def test_no_credential_reaches_the_environment(
        self, spec: SandboxSpec, forbidden: str
    ) -> None:
        assert forbidden not in spec.environment()

    def test_the_egress_token_does_not_travel_in_the_environment(
        self, spec: SandboxSpec
    ) -> None:
        """It goes in the job file instead: scoped to one job, expiring with it,
        and not inherited by every child process or recorded in every crash
        dump the way an environment variable is."""
        joined = " ".join(f"{k}={v}" for k, v in spec.environment().items())
        assert "token" not in joined.lower()

    def test_a_deployment_cannot_smuggle_a_secret_through_environment_extra(
        self, tmp_path: Path
    ) -> None:
        """`environment_extra` exists for the proxy URL. This pins what it is
        allowed to carry in the shipped configuration — the assertion is on the
        supervisor's own use of it, in `Supervisor._build_spec`."""
        from ilip.supervisor.service import Supervisor, SupervisorConfig

        config = SupervisorConfig(
            image="i",
            network="n",
            job_root=tmp_path,
            job_root_host=tmp_path,
            egress_proxy_url="http://gateway:8888",
            egress_token_secret="a-signing-key",  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        )
        supervisor = Supervisor(config, runner=None)  # type: ignore[arg-type]
        from ilip.supervisor.jobdir import JobPaths

        paths = JobPaths(local_root=tmp_path, host_root=tmp_path, job_id="job-1")
        built = supervisor._build_spec(paths)

        assert dict(built.environment_extra) == {"ILIP_EGRESS_PROXY_URL": "http://gateway:8888"}
        assert "a-signing-key" not in " ".join(built.docker_argv())


class TestTheContainerIsOneShot:
    """SR-DET-12: a fresh container per submission, destroyed after."""

    def test_it_never_restarts(self, spec: SandboxSpec) -> None:
        """A restart policy would resurrect a container the supervisor believes
        it destroyed, with the job directory already gone."""
        assert ("--restart", "no") in pairs(spec.docker_argv())

    def test_it_is_started_detached_so_the_supervisor_holds_the_clock(
        self, spec: SandboxSpec
    ) -> None:
        assert "--detach" in spec.docker_argv()

    def test_docker_run_rm_is_not_used(self, spec: SandboxSpec) -> None:
        """Teardown is the supervisor's, in a `finally`, so it does not depend on
        the daemon having observed a clean exit."""
        assert "--rm" not in spec.docker_argv()
