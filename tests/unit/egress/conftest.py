"""A real gateway, a real socket, and a controllable origin.

These fixtures start the actual :class:`EgressGateway` on a loopback port and
speak HTTP to it the way a browser would. Nothing is mocked on the request path:
the head is parsed by :mod:`ilip.egress.http`, the policy is the shipped policy,
and the response is relayed by the relay loop.

Two seams, and both are the subject of an assertion rather than a way around
one. The **resolver** is a table, so the answer a hostname gives is what the test
says it is and a rebinding flip happens on a schedule rather than on a timer. The
**connector** points every screened address at the local origin, and records
which address it was handed — which is how the pinned-IP requirement is asserted
directly instead of being inferred.

Loopback is never permitted by policy, in tests or anywhere else. That is why the
connector exists: the fixture origin is genuinely on 127.0.0.1, and the gateway
genuinely refuses to route there — the test harness bridges the two without the
policy learning anything.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import ssl
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field

import pytest

from ilip.core.addresses import IpAddress
from ilip.egress.budgets import TransferLimits
from ilip.egress.connlog import RecordingConnectionLog
from ilip.egress.fingerprint import DEFAULT_PROFILE
from ilip.egress.policy import EgressPolicy
from ilip.egress.proxy import EgressGateway, GatewayConfig
from ilip.egress.resolver import StaticResolver
from ilip.egress.tokens import TOKEN_HEADER, issue_token

SECRET = "unit-test-egress-signing-key"  # pragma: allowlist secret

#: The fixture origin answers as this host. It resolves to a public address so
#: policy allows it; the connector then routes it to the local origin.
TARGET_HOST = "target.test"
TARGET_ADDRESS = "93.184.216.34"


@dataclass
class Origin:
    """A scriptable HTTP origin. Answers whatever the test loaded into it."""

    response: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    #: Raw request bytes as the origin received them, one entry per connection.
    requests: list[bytes] = field(default_factory=list)
    #: Set to delay the first byte of the response, for the timeout tests.
    delay: float = 0.0
    #: When set, the origin sends the head and then dribbles forever.
    slowloris: bool = False
    port: int = 0
    _server: asyncio.Server | None = None
    _connections: list[asyncio.StreamWriter] = field(default_factory=list)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = bytearray()
            while b"\r\n\r\n" not in head:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                head.extend(chunk)
            self.requests.append(bytes(head))
            if self.delay:
                await asyncio.sleep(self.delay)
            writer.write(self.response)
            await writer.drain()
            if self.slowloris:
                while True:
                    await asyncio.sleep(0.05)
                    writer.write(b".")
                    await writer.drain()
        except (OSError, asyncio.CancelledError):
            return
        finally:
            with_suppressed_close(writer)

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        """Drop live connections before closing.

        `Server.wait_closed()` waits for open handlers, and the slowloris
        fixtures have handlers that never finish by design — so a teardown that
        only closes the server spends the fixture's whole sleep waiting for a
        connection the test has already finished with.
        """
        for writer in self._connections:
            with_suppressed_close(writer)
        self._connections.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


def with_suppressed_close(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError):
        writer.close()


@dataclass
class Harness:
    """One running gateway, plus everything a test needs to interrogate it."""

    gateway: EgressGateway
    origin: Origin
    log: RecordingConnectionLog
    resolver: StaticResolver
    port: int
    #: (address, port) for every connect the gateway asked for, in order.
    connects: list[tuple[IpAddress, int]]
    server: asyncio.Server

    def token(self, *, job_id: str = "job-1", trace_id: str = "trace-1", ttl: int = 300) -> str:
        return issue_token(
            secret=SECRET,
            job_id=job_id,
            trace_id=trace_id,
            ttl=dt.timedelta(seconds=ttl),
        )

    async def request(
        self,
        raw: bytes,
        *,
        read_all: bool = True,
        read_timeout: float = 5.0,
    ) -> bytes:
        """Send raw bytes to the proxy and read the whole reply."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(raw)
            await writer.drain()
            if not read_all:
                return await asyncio.wait_for(reader.read(65536), read_timeout)
            return await asyncio.wait_for(reader.read(), read_timeout)
        finally:
            with_suppressed_close(writer)

    async def get(
        self,
        url: str = f"http://{TARGET_HOST}/page",
        *,
        token: str | None = "",
        headers: dict[str, str] | None = None,
        method: str = "GET",
        read_timeout: float = 5.0,
    ) -> bytes:
        fields = {"host": TARGET_HOST, **(headers or {})}
        if token is not None:
            fields[TOKEN_HEADER] = token or self.token()
        head = f"{method} {url} HTTP/1.1\r\n" + "".join(
            f"{name}: {value}\r\n" for name, value in fields.items()
        )
        return await self.request(f"{head}\r\n".encode(), read_timeout=read_timeout)


def make_limits(**overrides: float | int) -> TransferLimits:
    base: dict[str, float | int] = {
        "connection_bytes": 8 * 1024 * 1024,
        "job_bytes": 32 * 1024 * 1024,
        "connect_timeout": 2.0,
        "idle_timeout": 2.0,
        "total_timeout": 5.0,
        "decompression_ratio": 200,
        "decompressed_bytes": 16 * 1024 * 1024,
    }
    base.update(overrides)
    return TransferLimits(**base)  # type: ignore[arg-type]


@pytest.fixture
def origin() -> Origin:
    return Origin()


@pytest.fixture
def answers() -> dict[str, object]:
    return {TARGET_HOST: [TARGET_ADDRESS]}


@pytest.fixture
def limits() -> TransferLimits:
    return make_limits()


@pytest.fixture
def gateway_config(limits: TransferLimits) -> GatewayConfig:
    return GatewayConfig(
        policy=EgressPolicy(),
        limits=limits,
        profile=DEFAULT_PROFILE,
        token_secret=SECRET,
    )


@pytest.fixture
async def harness(
    gateway_config: GatewayConfig,
    origin: Origin,
    answers: dict[str, object],
) -> AsyncIterator[Harness]:
    await origin.start()
    connects: list[tuple[IpAddress, int]] = []

    async def connector(
        address: IpAddress,
        port: int,
        *,
        ssl: ssl.SSLContext | None = None,
        server_hostname: str | None = None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        connects.append((address, port))
        del ssl, server_hostname
        return await asyncio.open_connection("127.0.0.1", origin.port)

    log = RecordingConnectionLog()
    resolver = StaticResolver(answers)  # type: ignore[arg-type]
    gateway = EgressGateway(
        gateway_config, resolver=resolver, connection_log=log, connector=connector
    )
    server = await gateway.serve("127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield Harness(
            gateway=gateway,
            origin=origin,
            log=log,
            resolver=resolver,
            port=port,
            connects=connects,
            server=server,
        )
    finally:
        server.close()
        await server.wait_closed()
        await origin.stop()


def status_of(response: bytes) -> int:
    return int(response.split(b" ", 2)[1])


def header_of(response: bytes, name: str) -> str | None:
    head = response.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    for line in head.split("\r\n")[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == name.lower():
            return value.strip()
    return None


def body_of(response: bytes) -> bytes:
    return response.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in response else b""


def received_headers(origin: Origin, index: int = 0) -> dict[str, str]:
    """The headers the origin actually saw, lower-cased."""
    text = origin.requests[index].decode("latin-1")
    headers: dict[str, str] = {}
    for line in text.split("\r\n")[1:]:
        if not line:
            break
        key, separator, value = line.partition(":")
        if separator:
            headers[key.strip().lower()] = value.strip()
    return headers


def build_response(
    *,
    status: int = 200,
    phrase: str = "OK",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    chunked: bool = False,
) -> bytes:
    fields = dict(headers or {})
    if chunked:
        fields["transfer-encoding"] = "chunked"
        encoded = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body) if body else b"0\r\n\r\n"
    else:
        fields.setdefault("content-length", str(len(body)))
        encoded = body
    head = f"HTTP/1.1 {status} {phrase}\r\n" + "".join(
        f"{name}: {value}\r\n" for name, value in fields.items()
    )
    return head.encode("latin-1") + b"\r\n" + encoded


Responder = Callable[[], bytes]
