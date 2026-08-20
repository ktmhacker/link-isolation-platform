"""SR-EGW-08 and SR-EGW-09: the record, and the absence of a control surface.

    SR-EGW-08 — The gateway MUST log, outside the detonation zone, every DNS
    answer, connection attempt, decision (allow/deny + reason), bytes
    transferred, and trace ID. *Test: log-content test; logs are append-only
    from the zone's perspective.*

    SR-EGW-09 — The gateway's policy configuration MUST be read-only at runtime
    and unreachable from the detonation network's management surface. *Test:
    mount and reachability assertions.*

SPEC.md §6.1 is the reason SR-EGW-08 exists in this shape: *sandbox-side logs
are treated as claims; gateway-side logs are treated as facts.* Everything the
detonation container says about where it went was said by attacker-run code. The
gateway's record is the corroboration — and it is only corroboration if the zone
cannot reach it, which is the "outside the detonation zone" clause. In Stage 1
that comes from the topology: records go to stdout, the runtime collects them,
and the collected stream lives somewhere an `internal: true` network has no route
to. The mount and reachability halves are asserted against the real stack in
``tests/integration/test_m4_egress.py``; what is asserted here is that the
records contain what an investigation needs, and that the gateway exposes no
surface through which the policy could be read or changed.

The cheapest way to guarantee "no management interface on the detonation
network" is for there to be no management interface at all, and that is what
:class:`TestThereIsNoManagementSurface` pins down — including against the
plausible future change of adding a debug endpoint "just for operators".
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator
from typing import Any

import pytest
import structlog

from ilip.egress.connlog import ConnectionRecord, EgressEvent, StructlogConnectionLog
from ilip.egress.policy import DenyReason

from .conftest import TARGET_HOST, Harness, Origin, build_response, status_of

pytestmark = pytest.mark.security


def _record(
    *,
    event: EgressEvent = EgressEvent.decision,
    allowed: bool | None = True,
    reason: str | None = None,
) -> ConnectionRecord:
    return ConnectionRecord(
        event=event,
        at=dt.datetime.now(dt.UTC),
        trace_id="trace-1",
        job_id="job-1",
        host="169.254.169.254",
        port=80,
        scheme="http",
        addresses=("169.254.169.254",),
        pinned_address="169.254.169.254",
        allowed=allowed,
        reason=reason,
    )


@pytest.fixture
def answers() -> dict[str, object]:
    return {
        TARGET_HOST: ["93.184.216.34", "93.184.216.35"],
        "internal.test": ["10.0.0.5"],
    }


class TestEveryRequiredFieldIsRecorded:
    async def test_the_dns_answer_is_recorded_whole(
        self, harness: Harness, origin: Origin
    ) -> None:
        """Every address, not only the one connected to. A rebinding attempt is
        visible as a host that answered differently between two records, and
        that is only visible if the whole answer set is kept."""
        await harness.get()
        answers = harness.log.of(EgressEvent.dns)
        assert answers
        assert answers[0].addresses == ("93.184.216.34", "93.184.216.35")
        assert answers[0].host == TARGET_HOST

    async def test_the_decision_is_recorded_with_its_reason(self, harness: Harness) -> None:
        await harness.get(url="http://internal.test/")
        decisions = harness.log.of(EgressEvent.decision)
        assert decisions[-1].allowed is False
        assert decisions[-1].reason == DenyReason.private.value

    async def test_an_allowed_decision_is_recorded_too(self, harness: Harness) -> None:
        """A log that only records refusals cannot answer "did it reach the
        target", which is the question an investigation actually opens with."""
        await harness.get()
        decisions = harness.log.of(EgressEvent.decision)
        assert decisions and decisions[-1].allowed is True

    async def test_bytes_transferred_are_recorded(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = build_response(body=b"z" * 4096)
        await harness.get()
        transfers = harness.log.of(EgressEvent.transfer)
        assert transfers
        assert transfers[-1].bytes_received >= 4096
        assert transfers[-1].bytes_sent > 0

    async def test_the_pinned_address_is_recorded(self, harness: Harness) -> None:
        """What the connection actually went to, as distinct from what was
        asked for."""
        await harness.get()
        assert harness.log.of(EgressEvent.transfer)[-1].pinned_address == "93.184.216.34"

    async def test_the_trace_and_job_ids_are_on_every_record(self, harness: Harness) -> None:
        await harness.get(token=harness.token(job_id="job-9", trace_id="trace-9"))
        assert harness.log.entries
        for entry in harness.log.entries:
            assert entry.trace_id == "trace-9"
            assert entry.job_id == "job-9"

    async def test_the_status_and_method_are_recorded(self, harness: Harness) -> None:
        await harness.get(method="GET")
        transfer = harness.log.of(EgressEvent.transfer)[-1]
        assert transfer.method == "GET"
        assert transfer.status == 200

    async def test_a_truncated_transfer_says_so(self, harness: Harness, origin: Origin) -> None:
        origin.response = build_response(headers={"content-length": "100000"}, body=b"short")
        await harness.get()
        assert harness.log.of(EgressEvent.transfer)[-1].truncated is True

    def test_the_record_serialises_to_json(self) -> None:
        """It is shipped as a log line, so it has to survive being one."""
        import datetime as dt

        record = ConnectionRecord(
            event=EgressEvent.decision,
            at=dt.datetime.now(dt.UTC),
            trace_id="t",
            job_id="j",
            host="target.test",
            port=443,
            scheme="https",
            addresses=("93.184.216.34",),
            allowed=False,
            reason=DenyReason.metadata.value,
        )
        payload = json.loads(json.dumps(record.as_dict()))
        assert payload["reason"] == "cloud_metadata"
        assert payload["addresses"] == ["93.184.216.34"]


class TestTheRecordCarriesNoIdentity:
    """SPEC.md §3.2 and SR-DET-02: the zone's traffic generates no log line
    naming a user.

    Resolving a trace back to a submitter is a query against the control plane's
    audit log, made by somebody authorised to make it — not a field sitting in a
    log that the detonation zone's own traffic wrote.
    """

    FORBIDDEN = ("user", "identity", "device", "tenant", "session", "subject", "email")

    async def test_no_field_names_a_principal(self, harness: Harness) -> None:
        await harness.get()
        assert harness.log.entries
        for entry in harness.log.entries:
            for key in entry.as_dict():
                assert not any(word in key for word in self.FORBIDDEN), (
                    f"the connection record carries an identity field: {key}"
                )

    def test_the_record_type_declares_no_identity_field(self) -> None:
        fields = set(ConnectionRecord.__dataclass_fields__)
        assert not any(word in name for name in fields for word in self.FORBIDDEN), (
            f"identity crept into the record shape: {sorted(fields)}"
        )


class TestTheProductionSinkIsStdout:
    """The sink the gateway actually uses in a container.

    Every test above runs against `RecordingConnectionLog`, which appends to a
    list — so none of them touches the code that turns a record into a log line.
    That gap shipped a real defect to the Compose run: `as_dict()` includes an
    `event` key, structlog's message keyword is also called `event`, and passing
    both raised `TypeError` from inside the logging call. Because it was raised
    on the connection path it took the whole handler with it: the caller got a
    closed socket instead of a refusal, and the log recorded a traceback instead
    of a decision.

    So this class calls the real sink, with the real logging pipeline
    configured, and reads the line that comes out.
    """

    @pytest.fixture(autouse=True)
    def _restore_logging(self) -> Iterator[None]:
        """Put the global logging configuration back afterwards.

        `configure_logging` installs `PrintLoggerFactory(file=sys.stdout)`,
        which captures the file object *at configure time*. Configured while
        pytest's capture is active, it keeps writing to a handle pytest closes
        at the end of the test — and every later test in the session that logs
        anything then dies on `I/O operation on closed file`. Which is exactly
        what happened: four unrelated tests in this module errored in setup.
        """
        yield
        structlog.reset_defaults()

    @staticmethod
    def emit(entry: ConnectionRecord, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
        """Configure the real pipeline, record, and read the line back.

        `configure_logging` is called inside the test rather than in a fixture
        because structlog's `PrintLogger` binds to whatever stdout is at the
        moment it is built — and pytest's capture swaps that file out on every
        `readouterr()`. Configured too early, the sink writes to a handle that
        has since been closed.
        """
        from ilip.core.config import Environment, LogFormat, Settings
        from ilip.core.logging import configure_logging

        configure_logging(
            Settings(  # type: ignore[call-arg]
                _env_file=None, environment=Environment.test, log_format=LogFormat.json
            )
        )
        StructlogConnectionLog().record(entry)
        line = capsys.readouterr().out.strip().splitlines()[-1]
        return dict(json.loads(line))

    def test_a_record_becomes_a_line(self, capsys: pytest.CaptureFixture[str]) -> None:
        payload = self.emit(_record(reason=DenyReason.metadata.value, allowed=False), capsys)
        assert payload["event"] == "egress_policy_decision"
        assert payload["reason"] == "cloud_metadata"
        assert payload["trace_id"] == "trace-1"
        assert payload["host"] == "169.254.169.254"
        assert payload["allowed"] is False

    @pytest.mark.parametrize("event", list(EgressEvent))
    def test_every_event_kind_survives_being_logged(
        self, capsys: pytest.CaptureFixture[str], event: EgressEvent
    ) -> None:
        """Parametrised over the enum rather than over a chosen few, because the
        defect this replaces was in the one line every event goes through."""
        payload = self.emit(_record(event=event), capsys)
        assert payload["event"] == f"egress_{event.value}"

    def test_it_does_not_write_its_own_file(self) -> None:
        """A file is a thing that fills up, and a thing the zone could
        conceivably reach. Stdout is collected by the runtime and lands
        somewhere an `internal: true` network has no route to."""
        import inspect

        assert "open(" not in inspect.getsource(StructlogConnectionLog)


class TestThereIsNoManagementSurface:
    """SR-EGW-09, from the side that can be asserted without a container."""

    async def test_healthz_is_the_only_endpoint(self, harness: Harness) -> None:
        for path in (
            "/",
            "/config",
            "/policy",
            "/metrics",
            "/admin",
            "/debug",
            "/status",
            "/-/reload",
            "/healthz/../config",
        ):
            response = await harness.request(
                f"GET {path} HTTP/1.1\r\nhost: gateway\r\n\r\n".encode()
            )
            assert status_of(response) == 404, f"{path} answered something"

    async def test_healthz_discloses_nothing_but_liveness(self, harness: Harness) -> None:
        response = await harness.request(b"GET /healthz HTTP/1.1\r\nhost: gateway\r\n\r\n")
        body = json.loads(response.split(b"\r\n\r\n", 1)[1])
        assert set(body) == {"status", "egress_ready"}

    async def test_the_policy_cannot_be_changed_over_the_wire(self, harness: Harness) -> None:
        """There is no verb that edits configuration, so the assertion is that
        every attempt to find one is a 404 rather than a 405."""
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            response = await harness.request(
                f"{method} /policy HTTP/1.1\r\nhost: gateway\r\ncontent-length: 0\r\n\r\n".encode()
            )
            assert status_of(response) == 404

    async def test_a_denial_does_not_disclose_the_policy(self, harness: Harness) -> None:
        """The reason is a category. Returning the matched CIDR would let the
        zone map the operator's network by submitting addresses and reading the
        refusals."""
        response = await harness.get(url="http://10.11.12.13/")
        body = response.split(b"\r\n\r\n", 1)[1]
        assert b"10." not in body
        assert b"/8" not in body
        assert json.loads(body) == {"error": {"code": "private"}}

    def test_the_policy_object_is_built_once_and_holds_no_setter(self) -> None:
        """Read-only at runtime, in the process as well as on disk."""
        from ilip.egress.policy import EgressPolicy

        policy = EgressPolicy()
        assert set(EgressPolicy.__slots__) == {
            "_allow_networks",
            "_allowed_ports",
            "_allowed_schemes",
        }
        assert isinstance(policy.allow_networks, tuple)
        assert isinstance(policy.allowed_ports, frozenset)
        with pytest.raises(AttributeError):
            policy.unknown_attribute = 1  # type: ignore[attr-defined]
