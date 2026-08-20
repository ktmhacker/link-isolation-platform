"""SR-EGW-01 as a structural gate on the Compose file.

    The detonation network MUST have no route to the control-plane network, the
    database, the queue, the object store, or the metadata service.
    *Verification: network test from inside the sandbox.*

The requirement's own verification method runs against a live stack and lives in
``tests/integration/test_m4_egress.py``. This file is the fast-loop gate beside
it, and it exists because of *how* this boundary breaks. Nobody deletes a
network. What happens is that a service acquires one more connection than it
had — the supervisor needs "just a peek" at the queue, an exporter needs to
scrape the gateway — and `detonation` appears in a `networks:` list that already
had `control` in it. That is a one-line diff, it works perfectly, and it
dissolves SPEC.md §3.2.

A gate in the Docker loop catches it eventually. A gate in the pre-commit loop
catches it in the diff that introduced it, which is the only place the reasoning
is still in somebody's head.

The parsing is deliberately plain: no Compose interpolation, no schema
validation, just the file as committed. What is asserted is what a reviewer
would read.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.security

COMPOSE = Path(__file__).resolve().parents[2] / "deploy" / "compose" / "docker-compose.yml"
FIREWALL = COMPOSE.parents[1] / "images" / "egress-firewall.sh"


def _rules(path: Path) -> list[str]:
    """The script's statements, without the comments.

    The comments explain the ranges at length — "a blanket 127/8 denial", "does
    not reach the host" — so a check that reads the raw text finds the
    discussion of a rule before the rule, and concludes the ordering is wrong.
    Same trap `sql_without_comments` exists for in the migration tests.
    """
    return [
        line.rstrip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


#: The four networks SPEC.md §12.1 names, and what each one is for.
EXPECTED_NETWORKS = {"control", "detonation", "egress", "edge"}

CONTROL_PLANE_SERVICES = {"postgres", "redis", "minio", "api"}


def compose_document() -> dict[str, Any]:
    """The compose file as a dict.

    PyYAML is not a project dependency and adding one to read a file the CI
    already parses would be a dependency taken on for a test. The subset of YAML
    this file uses is two levels of mapping and inline lists, which is small
    enough to read directly — and reading it directly means the test cannot be
    fooled by an anchor or a merge key that a reviewer would also miss.
    """
    services: dict[str, dict[str, Any]] = {}
    networks: dict[str, dict[str, Any]] = {}
    section: str | None = None
    service: str | None = None

    for raw in COMPOSE.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].rstrip() if not raw.strip().startswith("#") else ""
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()

        if indent == 0:
            section = stripped.rstrip(":").strip()
            service = None
            continue
        if section not in ("services", "networks"):
            continue
        if indent == 2 and stripped.endswith(":"):
            service = stripped.rstrip(":").strip()
            (services if section == "services" else networks)[service] = {}
            continue
        if indent == 2 and ":" in stripped:
            # `edge: {}` and friends.
            name, _, value = stripped.partition(":")
            service = name.strip()
            (services if section == "services" else networks)[service] = {
                "_inline": value.strip()
            }
            continue
        if service is None:
            continue
        target = (services if section == "services" else networks)[service]
        if indent == 4:
            key, _, value = stripped.partition(":")
            target[key.strip()] = value.strip()
            target.setdefault("_children", {})
        elif indent >= 6:
            key, _, value = stripped.partition(":")
            children = target.setdefault("_children", {})
            children[key.strip().lstrip("- ")] = value.strip()
    return {"services": services, "networks": networks}


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    parsed = compose_document()
    assert parsed["services"], "no services were parsed — the reader is broken"
    assert parsed["networks"], "no networks were parsed — the reader is broken"
    return parsed


def networks_of(service: str) -> set[str]:
    """Every network a service declares, in either spelling.

    Compose accepts `networks: [a, b]` and a nested mapping; the gateway uses
    the second because it pins a static address. A reader that understood only
    one form would silently return an empty set for the other — and an empty set
    passes every assertion below.
    """
    text = COMPOSE.read_text(encoding="utf-8")
    block = re.search(
        rf"^  {re.escape(service)}:\n(.*?)(?=^  \S|^\S)", text, re.MULTILINE | re.DOTALL
    )
    assert block, f"{service} is not in the compose file"
    body = block.group(1)

    inline = re.search(r"^    networks:\s*\[(.*?)\]\s*$", body, re.MULTILINE)
    if inline:
        return {name.strip() for name in inline.group(1).split(",") if name.strip()}

    nested = re.search(r"^    networks:\n(.*?)(?=^    \S|\Z)", body, re.MULTILINE | re.DOTALL)
    assert nested, f"{service} declares no networks"
    found = {
        match.group(1)
        for match in re.finditer(r"^      ([a-z][a-z0-9_-]*):", nested.group(1), re.MULTILINE)
    }
    assert found, f"{service}'s network block parsed as empty"
    return found


class TestTheFourNetworksExist:
    def test_each_one_is_declared(self, document: dict[str, Any]) -> None:
        assert set(document["networks"]) >= EXPECTED_NETWORKS

    @pytest.mark.parametrize("name", ["control", "detonation"])
    def test_the_internal_networks_are_internal(
        self, document: dict[str, Any], name: str
    ) -> None:
        """`internal: true` is what removes the default route. Without it the
        detonation bridge is an ordinary NAT'd network and every assertion about
        unreachability becomes false at once — including the metadata service."""
        assert document["networks"][name].get("internal") == "true", (
            f"the {name} network is not internal; it has a route off-host"
        )

    def test_the_egress_network_is_not_internal(self, document: dict[str, Any]) -> None:
        """The direction that keeps it a gateway rather than a wall."""
        assert document["networks"]["egress"].get("internal") != "true"

    @pytest.mark.parametrize("name", ["detonation", "egress"])
    def test_the_subnet_is_fixed_rather_than_allocated(
        self, document: dict[str, Any], name: str
    ) -> None:
        """The gateway binds a static address on the detonation subnet and
        refuses clients from outside it. Both would be guesses against an
        allocated range."""
        assert "ipam" in document["networks"][name]


class TestNothingBridgesControlAndDetonation:
    """SPEC.md §3.2, the platform's central structural claim."""

    def test_no_service_declares_both(self) -> None:
        offenders = {
            service
            for service in ("postgres", "redis", "minio", "api", "egress-gateway", "probe")
            if {"control", "detonation"} <= networks_of(service)
        }
        assert not offenders, (
            f"{sorted(offenders)} bridge the control and detonation networks. "
            "That path is the one thing this architecture exists not to have."
        )

    @pytest.mark.parametrize("service", sorted(CONTROL_PLANE_SERVICES))
    def test_no_control_plane_service_touches_detonation(self, service: str) -> None:
        assert "detonation" not in networks_of(service)

    def test_the_gateway_is_not_on_the_control_network(self) -> None:
        """It holds the detonation side. A gateway that could also reach
        Postgres would be the bridge, whatever its policy said."""
        assert networks_of("egress-gateway") == {"detonation", "egress"}

    def test_the_probe_is_on_the_detonation_network_alone(self) -> None:
        """It stands in for a detonation container, and the acceptance test is
        only meaningful if it has the same attachments one will have."""
        assert networks_of("probe") == {"detonation"}

    @pytest.mark.parametrize("service", ["fixture-site", "echo-server"])
    def test_the_test_fixtures_are_on_the_egress_network_alone(self, service: str) -> None:
        """As far as the gateway is concerned they are ordinary hosts on the
        internet. A fixture that could reach the control plane would be a
        test-only service with production reach."""
        assert networks_of(service) == {"egress"}


class TestTheGatewayIsNotAnOpenProxy:
    def test_it_binds_the_detonation_address_not_every_interface(self) -> None:
        """It holds an interface on `egress` too, and a listener on 0.0.0.0
        would be reachable from the one network that already has internet
        access."""
        text = COMPOSE.read_text(encoding="utf-8")
        assert "ILIP_EGRESS_LISTEN_HOST: 172.28.240.10" in text
        assert "ILIP_EGRESS_LISTEN_HOST: 0.0.0.0" not in text

    def test_it_restricts_its_clients_to_the_detonation_subnet(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        assert "ILIP_EGRESS_CLIENT_NETWORKS: 172.28.240.0/24" in text

    def test_the_allow_list_names_only_the_fixture_bridge(self) -> None:
        """The escape hatch, at its configured width. It must reach the fixture
        network and nothing else — and `Settings` refuses any value at all
        outside dev/test."""
        text = COMPOSE.read_text(encoding="utf-8")
        assert "ILIP_EGRESS_ALLOW_NETWORKS: 172.28.241.0/24" in text

    def test_it_requires_a_signing_key_to_start(self) -> None:
        """`:?` makes Compose refuse to start rather than interpolate an empty
        string — which would be a gateway that boots and refuses everything,
        looking like a bug rather than like a missing secret."""
        text = COMPOSE.read_text(encoding="utf-8")
        assert "${EGRESS_TOKEN_SECRET:?" in text


class TestTheGatewayContainerIsHardened:
    def test_it_drops_every_capability_then_takes_back_only_the_network_ones(
        self,
    ) -> None:
        """Four, all held by root and all used only during start-up: NET_ADMIN
        and NET_RAW to write the iptables rules, SETUID and SETGID because
        *dropping* privilege is itself privileged — `cap_drop: [ALL]` alone
        makes `setpriv` fail with EPERM and the container restart-loops.

        None survives the uid change. The runtime assertion that the gateway
        ends up with `CapEff: 0` is in the integration suite, read out of /proc
        rather than taken on trust from this file.
        """
        text = COMPOSE.read_text(encoding="utf-8")
        block = text[text.index("  egress-gateway:") : text.index("  fixture-site:")]
        assert "cap_drop: [ALL]" in block
        assert "cap_add: [NET_ADMIN, NET_RAW, SETUID, SETGID]" in block
        assert "no-new-privileges:true" in block
        assert "read_only: true" in block

    def test_the_entrypoint_drops_privileges(self) -> None:
        entrypoint = (COMPOSE.parents[1] / "images" / "egress-entrypoint.sh").read_text(
            encoding="utf-8"
        )
        assert "setpriv --reuid=10001 --regid=10001 --clear-groups" in entrypoint
        assert "exec " in entrypoint

    def test_the_firewall_failure_mode_is_refusal(self) -> None:
        """One control instead of two should be a refusal to start, not a log
        line somebody reads next week."""
        entrypoint = (COMPOSE.parents[1] / "images" / "egress-entrypoint.sh").read_text(
            encoding="utf-8"
        )
        assert 'MODE="${EGRESS_FIREWALL_MODE:-enforce}"' in entrypoint
        assert "exit 1" in entrypoint

    def test_the_firewall_permits_the_resolver_before_denying_loopback(self) -> None:
        """Two exemptions must precede the 127/8 REJECT, both learned the hard
        way from a running stack.

        Docker's embedded DNS is at 127.0.0.11 — a loopback address — so a
        blanket denial placed first removes all name resolution. And the
        resolver forwards the queries it cannot answer locally over that same
        loopback on a port it picks, so UDP has to be exempt too: permitting
        only `--dport 53` was tried, and the packets still being rejected were
        UDP to another port. The visible symptom was a lookup whose A record
        resolved perfectly well reporting `Temporary failure in name
        resolution`, because the unanswered AAAA turned into SERVFAIL.

        The ordering is read from the *rules*, not the file: the prose above
        them discusses 127.0.0.0/8 at length, and a naive `index()` finds the
        explanation rather than the rule it explains.
        """
        rules = _rules(FIREWALL)
        accept_resolver = rules.index('iptables -A "$CHAIN" -d 127.0.0.11/32 -j ACCEPT')
        accept_udp = rules.index('iptables -A "$CHAIN" -d 127.0.0.0/8 -p udp -j ACCEPT')
        deny = next(i for i, line in enumerate(rules) if "127.0.0.0/8 \\" in line)
        assert accept_resolver < deny
        assert accept_udp < deny

    def test_tcp_to_loopback_is_still_rejected(self) -> None:
        """The half of the loopback rule with security content. An
        SSRF-to-loopback is an HTTP connection, so it is TCP — the UDP exemption
        above is the resolver's plumbing and reaches nothing an attacker wants.
        """
        rules = _rules(FIREWALL)
        assert not any("-p tcp -j ACCEPT" in line for line in rules)
        assert any("127.0.0.0/8 \\" in line for line in rules)

    def test_the_firewall_denies_every_range_the_requirement_names(self) -> None:
        script = "\n".join(_rules(FIREWALL))
        for cidr in (
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "0.0.0.0/8",
        ):
            assert cidr in script, f"the kernel rules do not cover {cidr}"
        for cidr in ("::1/128", "fc00::/7", "fe80::/10", "64:ff9b::/96"):
            assert cidr in script, f"the IPv6 kernel rules do not cover {cidr}"


class TestTheFixtureServicesAreTestOnly:
    def test_they_publish_no_ports(self) -> None:
        """Test-only means test-only. A published port would make them reachable
        from the host, and a fixture that serves a decompression bomb should not
        be reachable from anywhere the tests are not."""
        text = COMPOSE.read_text(encoding="utf-8")
        for service, following in (
            ("  fixture-site:", "  echo-server:"),
            ("  echo-server:", "  probe:"),
            ("  probe:", "networks:"),
        ):
            block = text[text.index(service) : text.index(following)]
            assert "ports:" not in block, f"{service.strip()} publishes a port"

    def test_they_import_nothing_from_the_package_under_test(self) -> None:
        """A target that imported the code under test could fail for reasons
        that have nothing to do with the gateway."""
        for name in ("fixture_site", "echo_server"):
            source = (COMPOSE.parents[1] / "fixtures" / f"{name}.py").read_text(
                encoding="utf-8"
            )
            assert "import ilip" not in source
            assert "from ilip" not in source
