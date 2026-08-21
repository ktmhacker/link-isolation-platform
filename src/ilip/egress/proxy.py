"""EGW-1 — the egress gateway. The only route out of the detonation zone.

SPEC.md §4 (EGW-1), §6.2, §9.2. A forward proxy that trusts neither side: not
the sandbox asking, and not the target answering.

**Why a purpose-built proxy rather than Squid or Envoy.** SPEC.md §11.3 records
the decision, and this file is the argument for it. The property that has to hold
is *resolve once, screen every answer, connect to the address that was screened,
and re-check on every new host*. An ACL language can express "deny 10.0.0.0/8",
which sounds like the same thing and is not: it screens the address the resolver
happened to return to the ACL evaluation, and leaves the connect path free to
resolve again. Every DNS-rebinding bypass lives in that gap. Here the gap is
closed structurally — the connect path takes a :class:`ScreenedTarget`, which
holds addresses and cannot be constructed from a hostname without going through
policy.

**Two request shapes, because a browser sends two.** Chromium sends absolute-form
(``GET http://host/path HTTP/1.1``) for plaintext and ``CONNECT host:443`` for
TLS.

*Absolute-form* is fully visible: the gateway screens the target, rewrites the
outbound headers, meters the body, and inspects the ``Location`` of any redirect
before the sandbox is allowed to see it.

*CONNECT* is a TCP tunnel and the gateway can see nothing inside it. What it can
still do is exactly what SR-EGW-04 requires — resolve, screen the whole answer
set, and pin — and it does that for every tunnel. The consequence, stated rather
than papered over: **for HTTPS the per-redirect re-check is enforced by the fact
that a redirect to a new host forces a new CONNECT**, which is screened like any
other. A same-host redirect reaches the same screened address, so there is
nothing to re-check. A redirect to a non-``http(s)`` scheme is never sent to the
proxy at all — the browser handles it — and is refused browser-side in M5. The
only way to close that last gap here would be to terminate TLS in the egress
path, which means holding a CA private key in the component the detonation zone
talks to. That trade is not worth making, and pretending the gap is closed would
be worse than recording it.

**One exchange per connection.** The gateway sends ``Connection: close`` and
closes after a single absolute-form request/response. Connection reuse across an
attacker-controlled response is where request smuggling becomes exploitable, and
the cost of forbidding it — a TCP handshake per plaintext resource — is one the
detonation path can well afford.

**Failure is denial.** A missing signing key, an unresolvable name, a parse error
in the response head, an exceeded budget: every one of them ends the exchange.
SR-EGW-11 is not a mode, it is the absence of any code path that lets traffic
past when a check could not be completed.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime as dt
import ipaddress
import ssl
from dataclasses import dataclass, field
from typing import Final, Protocol
from urllib.parse import urlsplit

from ilip.core.addresses import IpAddress
from ilip.core.logging import get_logger
from ilip.egress import http as hp
from ilip.egress.budgets import (
    BudgetExceeded,
    ByteBudget,
    DecompressionGuard,
    TransferLimits,
)
from ilip.egress.connlog import (
    ConnectionLog,
    ConnectionRecord,
    EgressEvent,
    StructlogConnectionLog,
    address_strings,
)
from ilip.egress.fingerprint import DEFAULT_PROFILE, FingerprintProfile, outbound_headers
from ilip.egress.policy import DenyReason, EgressPolicy, IpNetwork
from ilip.egress.resolver import (
    EgressDenied,
    Resolver,
    ScreenedTarget,
    SystemResolver,
    screen_target,
)
from ilip.egress.tokens import TOKEN_HEADER, EgressToken, EgressTokenError, verify_token

__all__ = ["Connector", "EgressGateway", "GatewayConfig", "tcp_connector"]

_log = get_logger("ilip.egress.gateway")


class Connector(Protocol):
    """How a screened target becomes a socket.

    A seam, and one that earns itself twice over. It is the only signature in
    the gateway that takes an address and no name, so the unit suite can assert
    the exact thing SR-EGW-04 requires — *the connect path was handed the pinned
    address* — rather than inferring it from a packet capture. And it lets the
    transport tests point a real proxy at a real local origin without the policy
    having to be weakened to permit loopback, which is the one relaxation that
    must never exist anywhere, test configuration included.
    """

    async def __call__(
        self,
        address: IpAddress,
        port: int,
        *,
        ssl: ssl.SSLContext | None = None,
        server_hostname: str | None = None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]: ...


async def tcp_connector(
    address: IpAddress,
    port: int,
    *,
    ssl: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """The production connector: a TCP socket to a literal address."""
    return await asyncio.open_connection(
        str(address), port, ssl=ssl, server_hostname=server_hostname
    )


_RELAY_CHUNK: Final[int] = 64 * 1024
#: Cleared out of the job table this long after a token expires. Long enough
#: that a job's own retries share its budget, short enough that the table is not
#: a memory leak with a hostname.
_JOB_RETENTION: Final[dt.timedelta] = dt.timedelta(minutes=15)

_DECISION_HEADER: Final[str] = "x-ilip-egress-decision"
_REASON_HEADER: Final[str] = "x-ilip-egress-reason"

_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}


@dataclass(frozen=True, slots=True)
class GatewayConfig:
    policy: EgressPolicy
    limits: TransferLimits
    profile: FingerprintProfile = DEFAULT_PROFILE
    #: ``None`` means no signing key is configured, which means no egress at
    #: all. See SR-EGW-11 and the module docstring.
    token_secret: str | None = None
    #: Source networks permitted to use the proxy. Empty means "whatever the
    #: listener is bound to", which in Stage 1 is a static address on the
    #: detonation network — the topology is the primary control and this is the
    #: belt to its braces.
    client_networks: tuple[IpNetwork, ...] = ()
    #: 3xx responses relayed for one job before the chain is called a loop.
    max_redirects: int = 10

    @property
    def ready(self) -> bool:
        return bool(self.token_secret)


@dataclass(slots=True)
class _JobState:
    """Per-job state that outlives a single connection."""

    budget: ByteBudget
    expires_at: dt.datetime
    redirects: int = 0


@dataclass(frozen=True, slots=True)
class _Refusal(Exception):
    """An answer the gateway gives instead of connecting anywhere."""

    status: int
    reason: str
    phrase: str = "Forbidden"
    #: Headers the refusal itself requires. Only the 407 challenge uses this,
    #: and it must: `Proxy-Authenticate` is what makes a challenge a challenge.
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(slots=True)
class _Exchange:
    """What one connection is doing, for the log record it will eventually write."""

    trace_id: str = "-"
    job_id: str = "-"
    host: str = "-"
    port: int = 0
    scheme: str = "-"
    method: str | None = None
    hop: int = 0
    addresses: tuple[str, ...] = ()
    pinned: str | None = None
    sent: int = 0
    received: int = 0
    truncated: bool = False
    status: int | None = None
    tokens: EgressToken | None = field(default=None, repr=False)


class EgressGateway:
    """The proxy. One instance per process; one :meth:`handle` call per connection."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        resolver: Resolver | None = None,
        connection_log: ConnectionLog | None = None,
        connector: Connector | None = None,
    ) -> None:
        self._config = config
        self._resolver = resolver or SystemResolver()
        self._log = connection_log or StructlogConnectionLog()
        self._connector: Connector = connector or tcp_connector
        self._jobs: dict[str, _JobState] = {}

    @property
    def config(self) -> GatewayConfig:
        return self._config

    # -- server --------------------------------------------------------------

    async def serve(self, host: str, port: int) -> asyncio.Server:
        server = await asyncio.start_server(self.handle, host, port)
        _log.info(
            "egress_listening",
            host=host,
            port=port,
            ready=self._config.ready,
            allow_networks=[str(n) for n in self._config.policy.allow_networks],
            allowed_ports=sorted(self._config.policy.allowed_ports),
        )
        if not self._config.ready:
            _log.warning(
                "egress_fail_closed",
                note=(
                    "ILIP_EGRESS_TOKEN_SECRET is not configured. Every proxy "
                    "request is refused with 503 and no connection is made. "
                    "The gateway does not fall back to unauthenticated egress: "
                    "a detonation with no egress is a failed job, a detonation "
                    "with unpoliced egress is an open proxy."
                ),
            )
        return server

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        exchange = _Exchange()
        try:
            async with asyncio.timeout(self._config.limits.total_timeout):
                await self._dispatch(reader, writer, exchange)
        except TimeoutError:
            exchange.truncated = True
            with contextlib.suppress(OSError, hp.HttpParseError):
                await self._refuse(writer, _Refusal(504, "total_timeout", "Gateway Timeout"))
        except _Refusal as refusal:
            with contextlib.suppress(OSError):
                await self._refuse(writer, refusal)
        except (OSError, hp.HttpParseError) as exc:
            _log.info("egress_connection_error", error=type(exc).__name__)
        except Exception:
            # Deliberately broad, and only on this boundary. An unexpected
            # exception in a connection handler is a bug, and the question is
            # what a bug does to the *next* request: unhandled, asyncio logs a
            # traceback and drops the socket, so the caller sees a closed
            # connection rather than a refusal and the connection log records
            # nothing. Both are worse than a 502, and neither is more secure —
            # nothing is relayed either way.
            _log.exception(
                "egress_handler_failed",
                trace_id=exchange.trace_id,
                job_id=exchange.job_id,
                host=exchange.host,
            )
            with contextlib.suppress(OSError):
                await self._refuse(writer, _Refusal(502, "gateway_error", "Bad Gateway"))
        finally:
            with contextlib.suppress(OSError):
                writer.close()
                await writer.wait_closed()

    # -- dispatch ------------------------------------------------------------

    async def _dispatch(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        exchange: _Exchange,
    ) -> None:
        self._check_peer(writer)
        head, pre_body = await self._read_head(reader)
        exchange.method = head.method

        # Origin-form is not a proxy request. It is somebody talking to the
        # gateway itself, and the only thing the gateway will discuss is whether
        # it is alive.
        if head.target.startswith("/"):
            await self._serve_local(writer, head)
            return

        if not self._config.ready:
            raise _Refusal(503, "gateway_not_configured", "Service Unavailable")

        token = self._authorise(head)
        exchange.job_id = token.job_id
        exchange.trace_id = token.trace_id
        job = self._job_state(token)

        if head.method == "CONNECT":
            await self._handle_connect(reader, writer, head, exchange, job, pre_body)
        else:
            await self._handle_absolute(reader, writer, head, exchange, job, pre_body)

    def _check_peer(self, writer: asyncio.StreamWriter) -> None:
        networks = self._config.client_networks
        if not networks:
            return
        peer = writer.get_extra_info("peername")
        address = _peer_address(peer)
        if address is None or not any(address in network for network in networks):
            _log.warning("egress_peer_refused", peer=str(address) if address else "unknown")
            raise _Refusal(403, "peer_not_permitted")

    async def _read_head(self, reader: asyncio.StreamReader) -> tuple[hp.RequestHead, bytes]:
        raw, remainder = await self._read_until_blank(reader, self._config.limits.idle_timeout)
        return hp.parse_request_head(raw), remainder

    @staticmethod
    async def _read_until_blank(
        reader: asyncio.StreamReader, read_timeout: float
    ) -> tuple[bytes, bytes]:
        """Return the head and whatever of the body arrived with it.

        The split matters. A socket read returns whatever the kernel has, which
        for any small response is the head *and* the body in one buffer — so a
        reader that returns the whole buffer hands the head parser a fragment of
        the entity and gets told the message is malformed. Returning the
        remainder is what lets the relay start from the right byte instead of
        losing the first few hundred of every response.
        """
        buffer = bytearray()
        while True:
            index = buffer.find(b"\r\n\r\n")
            if index >= 0:
                return bytes(buffer[: index + 4]), bytes(buffer[index + 4 :])
            if len(buffer) > hp.MAX_HEADER_BYTES:
                raise hp.HttpParseError("header block too large")
            chunk = await asyncio.wait_for(reader.read(4096), read_timeout)
            if not chunk:
                raise hp.HttpParseError("connection closed before the head was complete")
            buffer.extend(chunk)

    def _authorise(self, head: hp.RequestHead) -> EgressToken:
        presented = head.get(TOKEN_HEADER)
        if presented is None:
            proxy_auth = head.get("proxy-authorization") or ""
            scheme, _, value = proxy_auth.partition(" ")
            scheme = scheme.lower()
            if scheme == "bearer":
                presented = value.strip()
            elif scheme == "basic":
                # Chromium speaks only Basic to a proxy, and from M5 the
                # sandbox *is* Chromium: neither a custom header nor a Bearer
                # scheme survives Playwright's proxy configuration, and the
                # CONNECT that carries it is issued by the browser rather than
                # by our code. The token is the password; the username is
                # ignored, because the token already names the job and a second
                # opinion about which job this is could only ever disagree.
                presented = _basic_password(value.strip())
        try:
            return verify_token(presented, secret=self._config.token_secret)
        except EgressTokenError as exc:
            # The reason goes to the log; the caller gets one undifferentiated
            # refusal. See `TokenRejection`.
            _log.info("egress_token_rejected", rejection=exc.rejection.value)
            if presented is None:
                # **No credential offered at all gets a challenge, not a
                # rejection.** A browser never volunteers `Proxy-Authorization`;
                # it sends the request bare and attaches credentials only after
                # a 407 naming a scheme it understands. Answering 403 here means
                # Chromium never retries, so a correctly configured proxy
                # password is never sent and every detonation comes back as a
                # forbidden page that reads like a policy decision. RFC 9110
                # §11.7.1 requires `Proxy-Authenticate` on a 407, and the
                # browser requires it in practice.
                raise _Refusal(
                    407,
                    "proxy_authentication_required",
                    "Proxy Authentication Required",
                    headers=(("proxy-authenticate", 'Basic realm="ilip-egress"'),),
                ) from exc
            # A credential was offered and was wrong. 403 rather than a second
            # challenge: re-challenging a client that has already answered
            # invites a retry loop, and a per-job token is not something anyone
            # is going to type more carefully the second time.
            raise _Refusal(403, "token_rejected") from exc

    def _job_state(self, token: EgressToken) -> _JobState:
        now = dt.datetime.now(dt.UTC)
        stale = [key for key, state in self._jobs.items() if state.expires_at < now]
        for key in stale:
            del self._jobs[key]

        state = self._jobs.get(token.job_id)
        if state is None:
            state = _JobState(
                budget=ByteBudget(self._config.limits.job_bytes, name="job_bytes"),
                expires_at=token.expires_at + _JOB_RETENTION,
            )
            self._jobs[token.job_id] = state
        return state

    # -- the two request shapes ---------------------------------------------

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        head: hp.RequestHead,
        exchange: _Exchange,
        job: _JobState,
        pre_body: bytes,
    ) -> None:
        host, port = _split_authority(head.target, default_port=443)
        # CONNECT carries no scheme. The port is what decides which one the
        # tunnel is for, and both are in the allowlist, so this only affects the
        # log line's accuracy — never the decision.
        scheme = "https" if port != 80 else "http"
        target = await self._screen(exchange, scheme=scheme, host=host, port=port)

        upstream_reader, upstream_writer = await self._connect(
            target, tls=False, exchange=exchange
        )
        try:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            if pre_body:
                # A client that pipelined its first TLS record behind the
                # CONNECT. Dropping it would stall the handshake.
                job.budget.spend(len(pre_body))
                exchange.sent += len(pre_body)
                upstream_writer.write(pre_body)
                await upstream_writer.drain()
            await self._tunnel(reader, writer, upstream_reader, upstream_writer, exchange, job)
        finally:
            with contextlib.suppress(OSError):
                upstream_writer.close()
                await upstream_writer.wait_closed()
            self._record_transfer(exchange)

    async def _handle_absolute(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        head: hp.RequestHead,
        exchange: _Exchange,
        job: _JobState,
        pre_body: bytes,
    ) -> None:
        parts = urlsplit(head.target)
        if not parts.scheme or not parts.netloc:
            raise _Refusal(400, "not_an_absolute_uri", "Bad Request")
        scheme = parts.scheme.lower()
        if "@" in parts.netloc:
            # Before the authority is split, not after. `user:pass@host` makes
            # `_split_authority` rpartition on the wrong colon and refuse it as a
            # malformed authority — a refusal, but for the wrong reason, and one
            # that hides a deliberate deception (`https://paypal.com@evil.tld`)
            # behind a parse error. Userinfo is stripped at intake and has no
            # business reappearing on a proxy request line.
            raise _Refusal(400, "userinfo_in_request_target", "Bad Request")
        default_port = _DEFAULT_PORTS.get(scheme, 0)
        host, port = _split_authority(parts.netloc, default_port=default_port)

        target = await self._screen(exchange, scheme=scheme, host=host, port=port)

        body = await self._read_request_body(reader, head, pre_body)
        upstream_reader, upstream_writer = await self._connect(
            target, tls=scheme == "https", exchange=exchange
        )
        try:
            await self._forward_request(upstream_writer, head, target, body, exchange, job)
            response, body_start = await self._read_response_head(upstream_reader)
            exchange.status = response.status
            await self._screen_redirect(response, exchange, job, target)
            await self._relay_response(
                upstream_reader, writer, response, head.method, exchange, job, body_start
            )
        finally:
            with contextlib.suppress(OSError):
                upstream_writer.close()
                await upstream_writer.wait_closed()
            self._record_transfer(exchange)

    # -- the policy path -----------------------------------------------------

    async def _screen(
        self, exchange: _Exchange, *, scheme: str, host: str, port: int
    ) -> ScreenedTarget:
        exchange.host = host
        exchange.port = port
        exchange.scheme = scheme
        try:
            target = await screen_target(
                resolver=self._resolver,
                policy=self._config.policy,
                scheme=scheme,
                host=host,
                port=port,
            )
        except EgressDenied as denied:
            self._record(
                exchange,
                EgressEvent.decision,
                allowed=False,
                reason=denied.reason.value,
                addresses=(str(denied.address),) if denied.address else (),
            )
            status = 502 if denied.reason is DenyReason.unresolvable else 403
            raise _Refusal(status, denied.reason.value) from denied

        exchange.addresses = address_strings(target.addresses)
        exchange.pinned = str(target.pinned)
        self._record(
            exchange,
            EgressEvent.dns,
            allowed=True,
            addresses=exchange.addresses,
        )
        self._record(exchange, EgressEvent.decision, allowed=True, addresses=exchange.addresses)
        return target

    async def _screen_redirect(
        self,
        response: hp.ResponseHead,
        exchange: _Exchange,
        job: _JobState,
        current: ScreenedTarget,
    ) -> None:
        """SR-EGW-05, applied before the sandbox ever sees the ``Location``.

        The browser would come back through the proxy for the next hop and be
        screened then, so this is defence in depth rather than the only control
        — but it is the difference between the sandbox knowing that an internal
        address exists and not knowing. A 302 to ``http://10.0.0.5:8080/admin``
        that reaches the page is a page that has learned an internal hostname
        resolves, which is reconnaissance whether or not the fetch succeeds.
        """
        if not 300 <= response.status < 400:
            return
        location = response.get("location")
        if location is None:
            return

        job.redirects += 1
        exchange.hop = job.redirects
        if job.redirects > self._config.max_redirects:
            self._record(exchange, EgressEvent.decision, allowed=False, reason="redirect_loop")
            raise _Refusal(502, "redirect_loop", "Bad Gateway")

        scheme, host, port = _resolve_location(location, current)
        if scheme is None:
            # A relative Location stays on a host that has already been
            # screened, and the browser will re-request through the proxy in any
            # case.
            return

        try:
            await screen_target(
                resolver=self._resolver,
                policy=self._config.policy,
                scheme=scheme,
                host=host,
                port=port,
            )
        except EgressDenied as denied:
            self._record(
                exchange,
                EgressEvent.decision,
                allowed=False,
                reason=denied.reason.value,
                addresses=(str(denied.address),) if denied.address else (),
                host=host,
                port=port,
                scheme=scheme,
            )
            raise _Refusal(403, denied.reason.value) from denied

    # -- the transport path --------------------------------------------------

    async def _connect(
        self, target: ScreenedTarget, *, tls: bool, exchange: _Exchange
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open a socket to the **pinned address**.

        ``target.pinned`` is an :class:`ipaddress` object that policy has already
        passed. There is no hostname in this call, which is the mechanical reason
        a rebinding flip between the check and the connect cannot happen: there
        is no second lookup for it to happen in.
        """
        context: ssl.SSLContext | None = None
        server_hostname: str | None = None
        if tls:
            context = ssl.create_default_context()
            # The certificate is validated against the *name*, while the packets
            # go to the *pinned address*. Both halves are needed: the address
            # stops rebinding, the name stops a permitted address serving a
            # certificate for somewhere else.
            server_hostname = target.host

        last: Exception | None = None
        for address in target.connect_targets():
            try:
                return await asyncio.wait_for(
                    self._connector(
                        address, target.port, ssl=context, server_hostname=server_hostname
                    ),
                    self._config.limits.connect_timeout,
                )
            except (OSError, ssl.SSLError, TimeoutError) as exc:
                last = exc
                continue

        self._record(exchange, EgressEvent.connect, allowed=True, reason="unreachable")
        raise _Refusal(502, "upstream_unreachable", "Bad Gateway") from last

    async def _read_request_body(
        self, reader: asyncio.StreamReader, head: hp.RequestHead, already_read: bytes
    ) -> bytes:
        transfer_encoding = head.get("transfer-encoding")
        raw_length = head.get("content-length")

        if transfer_encoding is not None:
            # Refused, in both of its forms, and for the same reason the
            # response path refuses it. With a Content-Length beside it the
            # message has two endings and the gateway would relay one while the
            # origin read the other -- request smuggling, from inside the
            # detonation zone, through the one component that is supposed to be
            # screening it. Without one, the body is chunked, and since the
            # gateway sets its own Content-Length and strips the hop-by-hop
            # Transfer-Encoding on the way out, forwarding it would silently
            # send the origin a body that does not match its framing. A browser
            # navigating does not send either shape.
            raise _Refusal(400, "transfer_encoding_not_accepted", "Bad Request")

        if raw_length is None:
            return b""
        if not raw_length.isdigit():
            raise _Refusal(400, "malformed_content_length", "Bad Request")
        length = int(raw_length)
        if length > self._config.limits.connection_bytes:
            raise _Refusal(413, "request_body_too_large", "Content Too Large")
        if length == 0:
            return b""
        if len(already_read) >= length:
            return already_read[:length]
        try:
            rest = await asyncio.wait_for(
                reader.readexactly(length - len(already_read)),
                self._config.limits.idle_timeout,
            )
        except asyncio.IncompleteReadError as exc:
            raise _Refusal(400, "truncated_request_body", "Bad Request") from exc
        return already_read + rest

    async def _forward_request(
        self,
        upstream: asyncio.StreamWriter,
        head: hp.RequestHead,
        target: ScreenedTarget,
        body: bytes,
        exchange: _Exchange,
        job: _JobState,
    ) -> None:
        parts = urlsplit(head.target)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        host_header = target.host
        if target.port != _DEFAULT_PORTS.get(target.scheme):
            host_header = f"{target.host}:{target.port}"

        headers = outbound_headers(head.as_dict(), self._config.profile, host=host_header)
        headers["connection"] = "close"
        if body:
            headers["content-length"] = str(len(body))
        else:
            headers.pop("content-length", None)

        payload = hp.render_headers(f"{head.method} {path} {head.version}", headers) + body
        job.budget.spend(len(payload))
        exchange.sent += len(payload)
        upstream.write(payload)
        await upstream.drain()

    async def _read_response_head(
        self, reader: asyncio.StreamReader
    ) -> tuple[hp.ResponseHead, bytes]:
        raw, remainder = await self._read_until_blank(reader, self._config.limits.idle_timeout)
        return hp.parse_response_head(raw), remainder

    async def _relay_response(
        self,
        upstream: asyncio.StreamReader,
        client: asyncio.StreamWriter,
        response: hp.ResponseHead,
        request_method: str,
        exchange: _Exchange,
        job: _JobState,
        body_start: bytes,
    ) -> None:
        framing = hp.body_framing(response, request_method=request_method)

        outbound = {
            name: value
            for name, value in response.headers
            if name
            not in {"connection", "keep-alive", "proxy-connection", "proxy-authenticate"}
        }
        outbound["connection"] = "close"
        outbound[_DECISION_HEADER] = "allow"
        client.write(
            hp.render_headers(
                f"{response.version} {response.status} {response.phrase}".rstrip(), outbound
            )
        )
        await client.drain()

        encoding = response.get("content-encoding") or ""
        guard = DecompressionGuard(encoding, self._config.limits) if encoding else None
        dechunker = hp.ChunkedBodyReader() if framing.chunked else None
        connection_budget = ByteBudget(
            self._config.limits.connection_bytes, name="connection_bytes"
        )

        remaining = framing.length
        pending = body_start
        try:
            while True:
                if remaining is not None and remaining <= 0:
                    break
                if pending:
                    chunk, pending = pending, b""
                    if remaining is not None:
                        chunk = chunk[:remaining]
                else:
                    size = _RELAY_CHUNK if remaining is None else min(_RELAY_CHUNK, remaining)
                    chunk = await asyncio.wait_for(
                        upstream.read(size), self._config.limits.idle_timeout
                    )
                if not chunk:
                    break
                connection_budget.spend(len(chunk))
                job.budget.spend(len(chunk))
                exchange.received += len(chunk)
                if guard is not None:
                    guard.feed(dechunker.feed(chunk) if dechunker is not None else chunk)
                client.write(chunk)
                await client.drain()
                if remaining is not None:
                    remaining -= len(chunk)
                if dechunker is not None and dechunker.complete:
                    break
        except (BudgetExceeded, hp.HttpParseError, TimeoutError) as exc:
            # The connection is dropped mid-body rather than finished. A
            # truncated page is a fact the analysis pipeline needs, so it is
            # recorded rather than smoothed over.
            exchange.truncated = True
            _log.warning(
                "egress_transfer_aborted",
                trace_id=exchange.trace_id,
                job_id=exchange.job_id,
                host=exchange.host,
                cause=type(exc).__name__,
                detail=str(exc),
            )
            return

        # The peer closed before delivering what it declared, or ended a chunked
        # body without a terminating chunk. Either way the browser holds less
        # page than the server said it was sending, and a verdict drawn from a
        # partial document has to know the document was partial — an attacker
        # who controls where the cut falls otherwise controls what the analyser
        # sees.
        if (remaining is not None and remaining > 0) or (
            dechunker is not None and not dechunker.complete
        ):
            exchange.truncated = True
            _log.info(
                "egress_transfer_short",
                trace_id=exchange.trace_id,
                job_id=exchange.job_id,
                host=exchange.host,
                declared=framing.length,
                received=exchange.received,
            )

    async def _tunnel(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        exchange: _Exchange,
        job: _JobState,
    ) -> None:
        connection_budget = ByteBudget(
            self._config.limits.connection_bytes, name="connection_bytes"
        )

        async def pump(
            source: asyncio.StreamReader,
            sink: asyncio.StreamWriter,
            outbound: bool,
        ) -> None:
            while True:
                chunk = await asyncio.wait_for(
                    source.read(_RELAY_CHUNK), self._config.limits.idle_timeout
                )
                if not chunk:
                    break
                connection_budget.spend(len(chunk))
                job.budget.spend(len(chunk))
                if outbound:
                    exchange.sent += len(chunk)
                else:
                    exchange.received += len(chunk)
                sink.write(chunk)
                await sink.drain()

        tasks = [
            asyncio.create_task(pump(client_reader, upstream_writer, True)),
            asyncio.create_task(pump(upstream_reader, client_writer, False)),
        ]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                exc = task.exception()
                if isinstance(exc, BudgetExceeded | TimeoutError):
                    exchange.truncated = True
                    _log.warning(
                        "egress_tunnel_aborted",
                        trace_id=exchange.trace_id,
                        job_id=exchange.job_id,
                        host=exchange.host,
                        cause=type(exc).__name__,
                    )
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    # -- responses the gateway writes itself ---------------------------------

    async def _serve_local(self, writer: asyncio.StreamWriter, head: hp.RequestHead) -> None:
        """The only surface the gateway exposes to the network it serves.

        Liveness and nothing else: no policy dump, no configuration, no counters
        keyed by host. SR-EGW-09 requires that the policy configuration be
        unreachable from the detonation network's management surface, and the
        cheapest way to guarantee that is for there to be no management surface.
        """
        if head.target.split("?", 1)[0] != "/healthz":
            await self._write(writer, 404, "Not Found", b'{"error":"not_found"}')
            return
        ready = "true" if self._config.ready else "false"
        body = f'{{"status":"ok","egress_ready":{ready}}}'.encode()
        await self._write(writer, 200, "OK", body)

    async def _refuse(self, writer: asyncio.StreamWriter, refusal: _Refusal) -> None:
        body = f'{{"error":{{"code":"{refusal.reason}"}}}}'.encode()
        extra = {_DECISION_HEADER: "deny", _REASON_HEADER: refusal.reason}
        extra.update(dict(refusal.headers))
        await self._write(writer, refusal.status, refusal.phrase, body, extra=extra)

    @staticmethod
    async def _write(
        writer: asyncio.StreamWriter,
        status: int,
        phrase: str,
        body: bytes,
        *,
        extra: dict[str, str] | None = None,
    ) -> None:
        headers = {
            "content-type": "application/json",
            "content-length": str(len(body)),
            "connection": "close",
            "cache-control": "no-store",
        }
        headers.update(extra or {})
        writer.write(hp.render_headers(f"HTTP/1.1 {status} {phrase}", headers) + body)
        await writer.drain()

    # -- logging -------------------------------------------------------------

    def _record(
        self,
        exchange: _Exchange,
        event: EgressEvent,
        *,
        allowed: bool | None = None,
        reason: str | None = None,
        addresses: tuple[str, ...] | None = None,
        host: str | None = None,
        port: int | None = None,
        scheme: str | None = None,
    ) -> None:
        self._log.record(
            ConnectionRecord(
                event=event,
                at=dt.datetime.now(dt.UTC),
                trace_id=exchange.trace_id,
                job_id=exchange.job_id,
                host=host if host is not None else exchange.host,
                port=port if port is not None else exchange.port,
                scheme=scheme if scheme is not None else exchange.scheme,
                addresses=addresses if addresses is not None else exchange.addresses,
                pinned_address=exchange.pinned,
                allowed=allowed,
                reason=reason,
                method=exchange.method,
                status=exchange.status,
                hop=exchange.hop,
            )
        )

    def _record_transfer(self, exchange: _Exchange) -> None:
        self._log.record(
            ConnectionRecord(
                event=EgressEvent.transfer,
                at=dt.datetime.now(dt.UTC),
                trace_id=exchange.trace_id,
                job_id=exchange.job_id,
                host=exchange.host,
                port=exchange.port,
                scheme=exchange.scheme,
                addresses=exchange.addresses,
                pinned_address=exchange.pinned,
                allowed=True,
                method=exchange.method,
                status=exchange.status,
                bytes_sent=exchange.sent,
                bytes_received=exchange.received,
                truncated=exchange.truncated,
                hop=exchange.hop,
            )
        )


# -- helpers -----------------------------------------------------------------


def _basic_password(encoded: str) -> str | None:
    """The password half of a Basic credential, or ``None`` if it is malformed.

    Never raises: a broken credential is an authorisation failure, and letting a
    padding error out of here would turn it into a 500 that says the gateway
    crashed rather than a 403 that says the caller was refused.
    """
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8", "strict")
    except (ValueError, UnicodeDecodeError):
        return None
    _, separator, password = decoded.partition(":")
    return password if separator else None


def _split_authority(authority: str, *, default_port: int) -> tuple[str, int]:
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 0:
            raise _Refusal(400, "malformed_authority", "Bad Request")
        host = authority[1:closing]
        rest = authority[closing + 1 :]
        port_text = rest[1:] if rest.startswith(":") else ""
    else:
        host, separator, port_text = authority.rpartition(":")
        if not separator:
            host, port_text = port_text, ""
    if not host:
        raise _Refusal(400, "malformed_authority", "Bad Request")
    if not port_text:
        if not default_port:
            raise _Refusal(400, "malformed_authority", "Bad Request")
        return host, default_port
    if not port_text.isdigit():
        raise _Refusal(400, "malformed_authority", "Bad Request")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise _Refusal(400, "malformed_authority", "Bad Request")
    return host, port


def _resolve_location(location: str, current: ScreenedTarget) -> tuple[str | None, str, int]:
    """Where a ``Location`` header points, as (scheme, host, port).

    A ``None`` scheme means the target is relative and therefore on the host
    already screened. An absolute target with an unknown scheme keeps its
    scheme, so that ``file://`` and ``gopher://`` reach
    :meth:`EgressPolicy.check_scheme` and are refused there rather than being
    quietly treated as relative.
    """
    parts = urlsplit(location.strip())
    if not parts.scheme:
        if parts.netloc:
            # A protocol-relative `//host/path` inherits the current scheme.
            host, port = _split_authority(
                parts.netloc, default_port=_DEFAULT_PORTS.get(current.scheme, 0)
            )
            return current.scheme, host, port
        return None, current.host, current.port

    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.netloc:
        # `file:///etc/passwd`, `gopher://host:70/`, `ftp://host/`,
        # `javascript:...`. The authority is deliberately not parsed: there is no
        # default port for a scheme the gateway will not speak, and inventing one
        # in order to reject the target would turn a scheme refusal into an
        # authority-parsing error. The scheme alone is enough.
        return scheme, "", 0
    host, port = _split_authority(parts.netloc, default_port=_DEFAULT_PORTS[scheme])
    return scheme, host, port


def _peer_address(peer: object) -> IpAddress | None:
    if not isinstance(peer, tuple) or not peer:
        return None
    try:
        return ipaddress.ip_address(str(peer[0]))
    except ValueError:
        return None
