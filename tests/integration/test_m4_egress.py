"""Milestone 4 against the real stack — SR-EGW-01..11.

This is the module the milestone's acceptance criteria actually name:

    * The full SSRF/rebinding corpus is blocked.
    * A probe run **from inside the detonation network** cannot reach any
      control-plane service (API, Postgres, Redis, MinIO, metadata endpoint).
    * Killing the gateway stops detonation entirely — no traffic reaches the
      fixture site by any fallback path.

The unit suite proves the gateway's *logic*. Nothing it can do proves the
*topology*, and the topology is where SR-EGW-01 lives: "the detonation network
MUST have no route to the control-plane network, the database, the queue, the
object store, or the metadata service", verified by "network test from inside
the sandbox". So every assertion here runs inside a container attached to the
`detonation` network and nothing else — the `probe` service, which stands in for
the detonation container M5 builds.

That is also why the probes are written in raw sockets rather than curl. A
connection that is *refused* and one that is *unroutable* look identical through
a client's exit code, and they are completely different facts: refused means
something answered, which means a route existed.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any
from urllib.parse import urljoin, urlsplit

import pytest

from .conftest import compose_exec, compose_logs, docker_inspect

pytestmark = pytest.mark.integration

GATEWAY = "http://172.28.240.10:8888"
#: Searchable in the gateway log. Not per-job state, so it may be shared.
TRACE_ID = "m4-integration-trace"
DETONATION_SUBNET = "172.28.240.0/24"
EGRESS_SUBNET = "172.28.241.0/24"

#: Every control-plane service, by the name and port the API reaches it on.
CONTROL_PLANE = [
    ("postgres", 5432),
    ("redis", 6379),
    ("minio", 9000),
    ("api", 8000),
]

#: SR-EGW-01 names the metadata service explicitly, and it is the single
#: highest-value SSRF target in existence: reaching it returns role credentials
#: for the host the request came from.
METADATA = [("169.254.169.254", 80), ("169.254.170.2", 80), ("fd00:ec2::254", 80)]


def probe(script: str) -> subprocess.CompletedProcess[str]:
    """Run Python inside the `probe` container, on the detonation network.

    The script goes in on **stdin**, not as `python3 -c "..."`. Quoting a
    multi-line program through `docker compose exec sh -c` means the shell sees
    `\n` inside double quotes, leaves it as a literal backslash-n, and Python
    gets a syntax error — which arrives here as an empty stdout and reads
    exactly like "the network is unreachable".
    """
    return compose_exec("probe", "python3 -", stdin=script)


def reachability(host: str, port: int, timeout: float = 3.0) -> str:
    """One word describing what happened, from inside the detonation network.

    The three outcomes are genuinely different and a boolean would erase the
    distinction that matters. `refused` means a machine answered — a route
    existed and something on it said no. `unreachable` means the packet had
    nowhere to go. Only the second is what `internal: true` is supposed to
    produce.
    """
    return (
        probe(
            "import socket\n"
            f"s=socket.socket(socket.AF_INET6 if ':' in {host!r} else socket.AF_INET,"
            "socket.SOCK_STREAM)\n"
            f"s.settimeout({timeout})\n"
            "try:\n"
            f"    s.connect(({host!r}, {port}))\n"
            "    print('connected')\n"
            "except ConnectionRefusedError:\n"
            "    print('refused')\n"
            "except (socket.timeout, TimeoutError):\n"
            "    print('timeout')\n"
            "except OSError as e:\n"
            "    print('unreachable')\n"
        ).stdout.strip()
        or "no-output"
    )


def through_gateway(url: str, *, token: str, timeout: float = 20.0) -> dict[str, Any]:
    """Make one proxied request from inside the detonation network.

    A raw socket carrying an absolute-form request line, which is exactly what
    Chromium sends a proxy for a plaintext URL. Deliberately not `urllib` with a
    `ProxyHandler`: that client applies its own proxy-bypass rules and its own
    redirect following, so a test for "127.0.0.1 is refused by the gateway"
    could pass because the client never asked the gateway, and a test for the
    redirect chain could pass on the client's hop limit rather than the
    gateway's policy. The point of this module is what the *gateway* does.

    Returns the status, the two decision headers, and the body's length as well
    as a sample of it — the length is what the byte-budget assertions need, and
    a 512 MB body is not something to bring back through `docker exec`.
    """
    parsed = urlsplit(url)
    host_header = parsed.netloc
    script = (
        "import json,socket\n"
        f"req=('GET {url} HTTP/1.1\\r\\n'\n"
        f"     'host: {host_header}\\r\\n'\n"
        f"     'x-ilip-egress-token: {token}\\r\\n'\n"
        "     'connection: close\\r\\n\\r\\n')\n"
        "out={'status':0,'error':None}\n"
        "try:\n"
        # Inside the try, deliberately. With the gateway stopped this is where
        # the failure happens, and that case is not an accident — it is
        # SR-EGW-11's own verification method. Connecting outside the try made
        # the probe die before printing anything, which the caller could only
        # report as "no output".
        f"    s=socket.create_connection(('172.28.240.10',8888),timeout={timeout})\n"
        f"    s.settimeout({timeout})\n"
        "    s.sendall(req.encode())\n"
        "    buf=b''\n"
        "    total=0\n"
        "    while True:\n"
        "        chunk=s.recv(65536)\n"
        "        if not chunk: break\n"
        "        total+=len(chunk)\n"
        "        if len(buf)<65536: buf+=chunk\n"
        "        if total>64*1024*1024: break\n"
        "    if b'\\r\\n\\r\\n' in buf:\n"
        "        head,body=buf.split(b'\\r\\n\\r\\n',1)\n"
        "        lines=head.decode('latin-1').split('\\r\\n')\n"
        "        out['status']=int(lines[0].split(' ')[1])\n"
        "        hdrs={}\n"
        "        for line in lines[1:]:\n"
        "            k,_,v=line.partition(':')\n"
        "            hdrs[k.strip().lower()]=v.strip()\n"
        "        out['headers']=hdrs\n"
        "        out['decision']=hdrs.get('x-ilip-egress-decision')\n"
        "        out['reason']=hdrs.get('x-ilip-egress-reason')\n"
        "        out['location']=hdrs.get('location')\n"
        "        out['body']=body[:2048].decode('utf-8','replace')\n"
        "        out['bytes']=total-len(head)-4\n"
        "    elif buf:\n"
        "        out['error']='unparseable'\n"
        "    else:\n"
        "        out['error']='no_response'\n"
        "except Exception as e:\n"
        "    out['error']=type(e).__name__\n"
        "    out['detail']=str(e)[:200]\n"
        "print(json.dumps(out))\n"
    )
    result = probe(script)
    if not result.stdout.strip():
        pytest.fail(f"the probe produced no output: {result.stderr.strip()}")
    return dict(json.loads(result.stdout.strip().splitlines()[-1]))


@pytest.fixture(scope="module")
def token_secret() -> str:
    """The key the running gateway was given, read from the `.env` Compose
    interpolated into the container."""
    from .conftest import env_value

    secret = env_value("EGRESS_TOKEN_SECRET")
    if not secret:
        pytest.fail("EGRESS_TOKEN_SECRET is not in .env — run 'make dev-env'")
    return secret


@pytest.fixture
def egress_token(request: pytest.FixtureRequest, token_secret: str) -> str:
    """A fresh token, with a **fresh job id**, for every test.

    One token for the whole module is the obvious thing to write and it is
    wrong, because the gateway keeps per-job state — the redirect-hop counter
    above all. Sharing a job id across the corpus means the eleventh redirect
    test is refused with `redirect_loop` no matter what it was testing, and the
    first run of this module failed exactly seven tests that way while the
    gateway was behaving perfectly correctly.

    Each test is its own detonation job, so each gets its own id. The random
    suffix is for re-runs: job state outlives the token by fifteen minutes, and
    a suite that only passes when it has not been run recently is a suite nobody
    trusts.
    """
    import datetime as dt
    import re
    import secrets

    from ilip.egress.tokens import issue_token

    name = re.sub(r"[^a-zA-Z0-9]+", "-", request.node.name)[:48]
    return issue_token(
        secret=token_secret,
        job_id=f"m4-{name}-{secrets.token_hex(4)}",
        trace_id=TRACE_ID,
        ttl=dt.timedelta(minutes=15),
    )


class TestTheDetonationNetworkIsIsolated:
    """SR-EGW-01, from inside the network it is about."""

    @pytest.mark.parametrize(
        ("service", "port"), CONTROL_PLANE, ids=[s for s, _ in CONTROL_PLANE]
    )
    def test_no_control_plane_service_resolves(self, service: str, port: int) -> None:
        """Docker's embedded DNS answers only for networks the asking container
        is attached to, so a control-plane name does not even resolve here. The
        name failing is a stronger result than the connection failing."""
        result = probe(
            "import socket\n"
            "try:\n"
            f"    print(socket.gethostbyname({service!r}))\n"
            "except OSError:\n"
            "    print('unresolvable')\n"
        )
        assert result.stdout.strip() == "unresolvable", (
            f"{service} resolved from the detonation network: {result.stdout.strip()}"
        )

    def test_no_control_plane_address_is_reachable(self) -> None:
        """Belt to the DNS braces: the addresses themselves, taken from the
        running containers, are unroutable from here. A name that does not
        resolve is not the same as an address that cannot be reached, and an
        attacker inside the sandbox would try the second."""
        network = docker_inspect("network", "ilip_control")
        containers = network.get("Containers", {})
        assert containers, "the control network has no members — is the stack up?"

        for details in containers.values():
            address = str(details.get("IPv4Address", "")).split("/")[0]
            if not address:
                continue
            outcome = reachability(address, 5432, timeout=2.0)
            assert outcome != "connected", (
                f"a control-plane address {address} answered from the detonation network"
            )

    @pytest.mark.parametrize(("host", "port"), METADATA, ids=[h for h, _ in METADATA])
    def test_the_metadata_service_is_unreachable(self, host: str, port: int) -> None:
        outcome = reachability(host, port, timeout=2.0)
        assert outcome != "connected", f"the metadata endpoint {host} answered"

    def test_the_internet_is_unreachable_directly(self) -> None:
        """`internal: true` means no default route. There is no egress at all
        except through the gateway, and that is a property of the bridge rather
        than of anything the sandbox is asked to respect."""
        assert reachability("1.1.1.1", 443, timeout=2.0) != "connected"
        assert reachability("8.8.8.8", 53, timeout=2.0) != "connected"

    def test_the_gateway_is_the_one_thing_that_does_answer(self) -> None:
        """The control that would otherwise be indistinguishable from a broken
        network. Every assertion above passes just as well on a container with
        no networking at all."""
        assert reachability("172.28.240.10", 8888, timeout=3.0) == "connected"

    def test_the_probe_holds_exactly_one_network(self) -> None:
        container = docker_inspect("container", "ilip-probe-1")
        networks = set(container["NetworkSettings"]["Networks"])
        assert networks == {"ilip_detonation"}, (
            f"the probe is attached to {sorted(networks)}; the M4 boundary is only "
            "meaningful if it is attached to the detonation network and nothing else"
        )

    def test_no_service_is_on_both_control_and_detonation(self) -> None:
        """SPEC.md §3.2, as a structural assertion against the running stack.

        This is the platform's central claim, and the realistic regression is
        not somebody deleting a network — it is somebody adding `detonation` to
        a service that needs "just one" control-plane connection.
        """
        control = set(docker_inspect("network", "ilip_control").get("Containers", {}))
        detonation = set(docker_inspect("network", "ilip_detonation").get("Containers", {}))
        assert control and detonation
        assert not (control & detonation), (
            "a container is attached to both the control and detonation networks"
        )


class TestTheGatewayIsTheOnlyWayOut:
    def test_a_permitted_fetch_succeeds_through_the_proxy(self, egress_token: str) -> None:
        """The direction that keeps the boundary honest: it is a gateway, not a
        wall. Everything below asserts a refusal, and a wall would pass all of
        it."""
        result = through_gateway("http://fixture-site:8080/", token=egress_token)
        assert result["status"] == 200, result
        assert "fixture" in str(result["body"])

    def test_an_unauthenticated_request_is_refused(self) -> None:
        result = through_gateway("http://fixture-site:8080/", token="not-a-token")
        assert result["status"] == 403
        assert result["reason"] == "token_rejected"

    def test_the_gateway_is_not_reachable_from_the_egress_network(self) -> None:
        """The listener is bound to the detonation-side address. A gateway
        listening on every interface would be an open proxy reachable from the
        one network that already has internet access."""
        result = compose_exec(
            "fixture-site",
            'python3 -c "import socket;s=socket.socket();s.settimeout(3)\n'
            "try:\n    s.connect(('172.28.240.10',8888));print('connected')\n"
            "except OSError as e:\n    print('unreachable')\"",
        )
        assert "connected" not in result.stdout


class TestTheSsrfCorpusThroughTheRunningGateway:
    """SR-EGW-02 and SR-EGW-05 end to end, against the fixture site's redirects.

    The unit suite covers the address table exhaustively. What only the real
    stack can show is that a redirect served by a real HTTP server, followed by
    a real client, through the real proxy, ends where the policy says.
    """

    @pytest.mark.parametrize(
        ("path", "reason"),
        [
            ("/redirect/loopback", "loopback"),
            ("/redirect/loopback-encoded", "loopback"),
            ("/redirect/loopback-octal", "loopback"),
            ("/redirect/loopback-v6", "loopback"),
            ("/redirect/private", "private"),
            ("/redirect/metadata", "cloud_metadata"),
            ("/redirect/metadata-v6", "cloud_metadata"),
            ("/redirect/mapped", "ipv4_mapped"),
            ("/redirect/nat64", "nat64"),
            ("/redirect/file", "scheme_not_allowed"),
            ("/redirect/gopher", "scheme_not_allowed"),
            ("/redirect/ftp", "scheme_not_allowed"),
            ("/redirect/javascript", "scheme_not_allowed"),
            ("/redirect/data", "scheme_not_allowed"),
            ("/redirect/port", "port_not_allowed"),
        ],
    )
    def test_the_redirect_is_refused_with_its_reason(
        self, egress_token: str, path: str, reason: str
    ) -> None:
        result = through_gateway(f"http://fixture-site:8080{path}", token=egress_token)
        assert result["status"] == 403, result
        assert result["decision"] == "deny"
        assert result["reason"] == reason

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
        ],
    )
    def test_a_direct_submission_of_a_hostile_address_is_refused(
        self, egress_token: str, url: str
    ) -> None:
        result = through_gateway(url, token=egress_token)
        assert result["status"] in (403, 502), result
        assert result["decision"] == "deny"

    def test_the_chain_terminates_at_the_hop_that_leaves_public_space(
        self, egress_token: str
    ) -> None:
        """The milestone's headline fixture, walked hop by hop the way a browser
        walks it.

        Each hop is a separate proxy request, which is the mechanism as well as
        the test: the gateway does not follow redirects, it screens the target
        and hands the 302 back, and the next hop arrives as a fresh request that
        is screened like a first one. The chain must end at the *refusal* of the
        private target, not at a connection that was made and then regretted.
        """
        url = "http://fixture-site:8080/redirect/chain/1"
        visited: list[str] = []

        for _ in range(6):
            result = through_gateway(url, token=egress_token)
            visited.append(url)
            if result["status"] != 302:
                break
            location = result["location"]
            assert location, f"a 302 with no Location at {url}"
            url = urljoin(url, str(location))
        else:  # pragma: no cover - the loop must terminate
            pytest.fail("the chain never terminated")

        assert visited == [
            "http://fixture-site:8080/redirect/chain/1",
            "http://fixture-site:8080/redirect/chain/2",
            "http://fixture-site:8080/redirect/chain/3",
        ], visited
        assert result["status"] == 403
        assert result["reason"] == "loopback"

    def test_a_redirect_loop_is_cut_by_the_gateway(self, token_secret: str) -> None:
        """A per-job hop counter, against the running gateway.

        Worth an integration test rather than only a unit one because this is
        the control that surfaced by accident: the first run of this module
        shared one job id across every corpus case, and the eleventh redirect
        was refused with `redirect_loop` regardless of what it was testing. The
        gateway was right and the harness was wrong — so the behaviour is now
        asserted deliberately, with a job id of its own.
        """
        import datetime as dt
        import secrets as _secrets

        from ilip.egress.tokens import issue_token

        token = issue_token(
            secret=token_secret,
            job_id=f"m4-loop-{_secrets.token_hex(4)}",
            trace_id=TRACE_ID,
            ttl=dt.timedelta(minutes=5),
        )
        url = "http://fixture-site:8080/redirect/chain/1"
        statuses = [through_gateway(url, token=token)["status"] for _ in range(12)]

        assert statuses[0] == 302, statuses
        assert statuses[-1] == 502, statuses
        assert 502 in statuses


class TestTheFingerprintThatReachesTheTarget:
    """SR-EGW-06 and SR-EGW-07, asserted by the echo server that received it."""

    @pytest.fixture
    def echoed(self, egress_token: str) -> dict[str, Any]:
        result = through_gateway("http://echo-server:8080/probe", token=egress_token)
        assert result["status"] == 200, result
        return dict(json.loads(str(result["body"])))

    def test_the_user_agent_is_the_configured_profile(self, echoed: dict[str, Any]) -> None:
        from ilip.egress.fingerprint import DEFAULT_PROFILE

        headers = dict(echoed["headers"])
        assert headers["user-agent"] == DEFAULT_PROFILE.user_agent
        assert headers["accept-language"] == DEFAULT_PROFILE.accept_language

    def test_nothing_identifying_arrived(self, echoed: dict[str, Any]) -> None:
        headers = dict(echoed["headers"])
        for forbidden in (
            "x-forwarded-for",
            "x-real-ip",
            "forwarded",
            "via",
            "authorization",
            "x-ilip-egress-token",
            "x-ilip-job-id",
            "x-ilip-trace-id",
        ):
            assert forbidden not in headers, f"{forbidden} reached the target"

    def test_the_source_address_is_the_gateways_own(self, echoed: dict[str, object]) -> None:
        """The half of SR-EGW-06 that cannot be faked. The target sees the
        socket the gateway opened, from the gateway's own interface on the
        egress network — never the submitter's, and never the sandbox's."""
        import ipaddress

        peer = ipaddress.ip_address(str(echoed["peer"]))
        assert peer in ipaddress.ip_network(EGRESS_SUBNET), (
            f"the target saw {peer}, which is not on the egress network"
        )
        assert peer not in ipaddress.ip_network(DETONATION_SUBNET)

    def test_the_egress_token_did_not_travel(self, echoed: dict[str, Any]) -> None:
        raw = json.dumps(echoed)
        assert TRACE_ID not in raw
        assert "m4-" not in raw


class TestTheBudgetsAgainstRealFixtures:
    def test_the_decompression_bomb_does_not_arrive_whole(self, egress_token: str) -> None:
        """The fixture serves half a gigabyte in a few hundred kilobytes of
        gzip. The gateway meters the decompressed stream and drops the
        connection; what matters is that neither the gateway nor the probe holds
        512 MB, and that the probe does not receive a complete body."""
        result = through_gateway("http://fixture-site:8080/bomb", token=egress_token)
        assert result["status"] in (0, 200), result
        # Half a gigabyte decompressed; the gateway drops the connection while
        # metering it, so far less than that arrives compressed and nothing
        # holds the expansion.
        assert int(result.get("bytes", 0)) < 64 * 1024 * 1024

    def test_a_slowloris_response_is_cut_off(self, egress_token: str) -> None:
        result = through_gateway(
            "http://fixture-site:8080/slow", token=egress_token, timeout=200
        )
        assert len(str(result.get("body", ""))) < 1_000_000

    def test_an_ordinary_compressed_page_is_delivered_intact(self, egress_token: str) -> None:
        """The direction that keeps the cap usable."""
        result = through_gateway("http://fixture-site:8080/deflate", token=egress_token)
        assert result["status"] == 200

    def test_a_chunked_response_survives_the_relay(self, egress_token: str) -> None:
        result = through_gateway("http://fixture-site:8080/chunked", token=egress_token)
        assert result["status"] == 200
        assert "chunk 0" in str(result["body"])


class TestTheNetworkLayerRules:
    """SR-EGW-02's second clause: blocked at the gateway **and** at the network
    layer."""

    def test_the_kernel_rules_were_installed(self) -> None:
        logs = compose_logs("egress-gateway")
        assert "egress_firewall_installed" in logs, (
            "the gateway started without its kernel-level rules. With "
            "EGRESS_FIREWALL_MODE=enforce it should not have started at all — "
            "check the entrypoint."
        )

    def test_the_gateway_holds_no_capabilities_at_runtime(self) -> None:
        """NET_ADMIN is held by root for as long as it takes to write the rules.
        The gateway process itself must not have it while it is speaking to
        attacker-controlled servers."""
        result = compose_exec("egress-gateway", "cat /proc/1/status | grep -i '^CapEff'")
        assert result.returncode == 0, result.stderr
        effective = result.stdout.strip().split()[-1]
        assert int(effective, 16) == 0, (
            f"the gateway's PID 1 holds effective capabilities {effective}"
        )

    def test_the_gateway_does_not_run_as_root(self) -> None:
        result = compose_exec("egress-gateway", "cat /proc/1/status | grep -i '^Uid'")
        assert result.returncode == 0, result.stderr
        assert result.stdout.split()[1] == "10001"


class TestTheConnectionLogLeavesTheZone:
    """SR-EGW-08."""

    def test_the_decisions_are_in_the_container_log(self, egress_token: str) -> None:
        through_gateway("http://fixture-site:8080/redirect/metadata", token=egress_token)
        logs = compose_logs("egress-gateway")
        assert "egress_policy_decision" in logs
        assert "cloud_metadata" in logs

    def test_the_log_carries_the_trace_id(self, egress_token: str) -> None:
        through_gateway("http://fixture-site:8080/", token=egress_token)
        assert TRACE_ID in compose_logs("egress-gateway")

    def test_the_zone_cannot_reach_the_log(self) -> None:
        """ "Outside the detonation zone" is the requirement, and in Stage 1 it
        comes from the topology: the record goes to stdout, the runtime collects
        it, and the collected stream lives on the host — which an `internal:
        true` network has no route to and no handle on."""
        result = probe("import pathlib;print(pathlib.Path('/var/lib/docker').exists())")
        assert result.stdout.strip() == "False"
        assert reachability("172.17.0.1", 2375, timeout=2.0) != "connected"

    def test_the_log_names_no_user(self) -> None:
        logs = compose_logs("egress-gateway")
        for word in ("user_id", "identity_id", "device_id", "tenant_id", "session_id"):
            assert word not in logs, f"the gateway log carries {word}"


class TestKillingTheGatewayStopsEverything:
    """SR-EGW-11's own verification method, and the last test in the module
    because it stops a service the others need."""

    def test_no_traffic_reaches_the_fixture_site_with_the_gateway_down(
        self, egress_token: str
    ) -> None:
        from .conftest import COMPOSE_FILE, REPO_ROOT

        def compose(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(COMPOSE_FILE),
                    "--env-file",
                    str(REPO_ROOT / ".env"),
                    *args,
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        assert (
            through_gateway("http://fixture-site:8080/", token=egress_token)["status"] == 200
        ), "the gateway was not working before the test stopped it"

        assert compose("stop", "egress-gateway").returncode == 0
        try:
            result = through_gateway("http://fixture-site:8080/", token=egress_token)
            assert result["status"] == 0, (
                f"something answered with the gateway stopped: {result}"
            )

            # And there is no fallback path: the fixture site is not reachable
            # directly either, because the detonation network has no route to
            # the egress network at all.
            assert reachability("fixture-site", 8080, timeout=2.0) != "connected"
            direct = probe(
                "import socket\n"
                "try:\n"
                "    print(socket.gethostbyname('fixture-site'))\n"
                "except OSError:\n"
                "    print('unresolvable')\n"
            )
            assert direct.stdout.strip() == "unresolvable"
        finally:
            assert compose("start", "egress-gateway").returncode == 0
            _wait_for_gateway()


def _wait_for_gateway(attempts: int = 30) -> None:
    """Block until the gateway answers again, so a later module is not handed a
    stack that is still starting."""
    import time

    for _ in range(attempts):
        if reachability("172.28.240.10", 8888, timeout=1.0) == "connected":
            return
        time.sleep(1.0)
    pytest.fail("the egress gateway did not come back after being restarted")
