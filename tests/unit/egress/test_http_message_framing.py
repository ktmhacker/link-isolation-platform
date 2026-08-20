"""Message framing at the gateway: refuse rather than repair.

Not one of the numbered SR-EGW requirements, and the file every one of them
rests on. A gateway makes a policy decision about a message and then relays it;
if the gateway and the browser disagree about where that message *ends*, the
browser acts on a second message the gateway never screened. That is request
smuggling, and it turns every SR-EGW control into a control on the first half of
the traffic.

Each ambiguity below has an "obvious" interpretation, and taking it is precisely
the bug: the obvious interpretation is one implementation's, and the exploit is
the existence of another implementation that reads it differently. So the answer
is always the same — refuse the message.

The gateway's structural defence is in the same family and is asserted at the
end: **one exchange per connection**. Connection reuse across an
attacker-controlled response is what makes a framing disagreement exploitable
rather than merely wrong, and a plaintext TCP handshake per resource is a price
the detonation path can afford.
"""

from __future__ import annotations

import pytest

from ilip.egress.http import (
    ChunkedBodyReader,
    HttpParseError,
    body_framing,
    parse_request_head,
    parse_response_head,
    render_headers,
)

from .conftest import TARGET_HOST, Harness, Origin, status_of

pytestmark = pytest.mark.security


class TestTheRequestHead:
    def test_an_ordinary_request_parses(self) -> None:
        head = parse_request_head(
            b"GET http://target.test/a HTTP/1.1\r\nHost: target.test\r\nX-A: 1\r\n\r\n"
        )
        assert head.method == "GET"
        assert head.target == "http://target.test/a"
        assert head.get("host") == "target.test"
        assert head.get("HOST") == "target.test"

    @pytest.mark.parametrize(
        "raw",
        [
            b"GET\r\n\r\n",
            b"GET /a\r\n\r\n",
            b"GET /a HTTP/1.1 extra\r\n\r\n",
            b"GE T /a HTTP/1.1\r\n\r\n",
            b"GET  HTTP/1.1\r\n\r\n",
            b"GET /a HTTP/2.0\r\n\r\n",
            b"GET /a HTTP/0.9\r\n\r\n",
            b"G\x00ET /a HTTP/1.1\r\n\r\n",
        ],
    )
    def test_a_malformed_request_line_is_refused(self, raw: bytes) -> None:
        with pytest.raises(HttpParseError):
            parse_request_head(raw)

    @pytest.mark.parametrize(
        ("raw", "why"),
        [
            (
                b"GET /a HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
                "two content-lengths",
            ),
            (b"GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "two hosts"),
            (
                b"GET /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n\r\n",
                "two transfer-encodings",
            ),
        ],
    )
    def test_conflicting_framing_headers_are_refused(self, raw: bytes, why: str) -> None:
        """Which of two `Content-Length` headers wins is the entire mechanism of
        CL.CL smuggling: front end takes one, back end takes the other."""
        with pytest.raises(HttpParseError):
            parse_request_head(raw)

    def test_a_repeated_header_that_does_not_frame_is_allowed(self) -> None:
        """`Accept` twice is ordinary. Refusing every duplicate would refuse
        ordinary traffic, and a gate that refuses ordinary traffic gets turned
        off."""
        head = parse_request_head(
            b"GET /a HTTP/1.1\r\nAccept: text/html\r\nAccept: */*\r\n\r\n"
        )
        assert len(head.headers) == 2

    def test_identical_repeated_framing_headers_are_tolerated(self) -> None:
        """`Content-Length: 5` twice is redundant but unambiguous — every
        implementation reads the same message out of it."""
        head = parse_request_head(
            b"GET /a HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"
        )
        assert head.get("content-length") == "5"

    def test_obsolete_line_folding_is_refused(self) -> None:
        """Deprecated by RFC 9110 §5.2 and a reliable smuggling primitive:
        implementations disagree about whether the continuation belongs to the
        previous field."""
        with pytest.raises(HttpParseError):
            parse_request_head(b"GET /a HTTP/1.1\r\nX-A: one\r\n  Content-Length: 5\r\n\r\n")

    def test_a_bare_newline_terminator_is_refused(self) -> None:
        """Some servers accept a bare LF and some do not, which is the whole
        mechanism of CL.TE smuggling."""
        with pytest.raises(HttpParseError):
            parse_request_head(b"GET /a HTTP/1.1\r\nX-A: 1\nContent-Length: 5\r\n\r\n")

    @pytest.mark.parametrize("injected", [b"\x00", b"\r", b"\n"])
    def test_a_control_character_in_a_value_is_refused(self, injected: bytes) -> None:
        with pytest.raises(HttpParseError):
            parse_request_head(b"GET /a HTTP/1.1\r\nX-A: va" + injected + b"lue\r\n\r\n")

    def test_a_header_name_that_is_not_a_token_is_refused(self) -> None:
        with pytest.raises(HttpParseError):
            parse_request_head(b"GET /a HTTP/1.1\r\nX A: 1\r\n\r\n")

    def test_an_oversized_head_is_refused(self) -> None:
        with pytest.raises(HttpParseError):
            parse_request_head(b"GET /a HTTP/1.1\r\nX-A: " + b"z" * 70_000 + b"\r\n\r\n")

    def test_too_many_fields_are_refused(self) -> None:
        fields = b"".join(b"X-%d: 1\r\n" % index for index in range(400))
        with pytest.raises(HttpParseError):
            parse_request_head(b"GET /a HTTP/1.1\r\n" + fields + b"\r\n")


class TestTheResponseHead:
    def test_an_ordinary_response_parses(self) -> None:
        head = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
        assert head.status == 200
        assert head.phrase == "OK"

    def test_a_status_line_with_no_phrase_parses(self) -> None:
        assert parse_response_head(b"HTTP/1.1 204\r\n\r\n").status == 204

    @pytest.mark.parametrize(
        "raw",
        [
            b"HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 abc OK\r\n\r\n",
            b"HTTP/1.1 99 Too Low\r\n\r\n",
            b"HTTP/1.1 600 Too High\r\n\r\n",
            b"ICAP/1.0 200 OK\r\n\r\n",
            b"200 OK\r\n\r\n",
        ],
    )
    def test_a_malformed_status_line_is_refused(self, raw: bytes) -> None:
        with pytest.raises(HttpParseError):
            parse_response_head(raw)


class TestBodyFraming:
    def test_content_length_frames_the_body(self) -> None:
        head = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n")
        framing = body_framing(head, request_method="GET")
        assert framing.length == 42 and not framing.chunked

    def test_chunked_frames_the_body(self) -> None:
        head = parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        assert body_framing(head, request_method="GET").chunked

    def test_both_together_are_refused(self) -> None:
        """The specification says to ignore `Content-Length`; implementations
        disagree in practice, and the disagreement is the exploit."""
        head = parse_response_head(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
        )
        with pytest.raises(HttpParseError):
            body_framing(head, request_method="GET")

    def test_an_unsupported_transfer_encoding_is_refused(self) -> None:
        head = parse_response_head(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        )
        with pytest.raises(HttpParseError):
            body_framing(head, request_method="GET")

    @pytest.mark.parametrize("status", [204, 304, 100, 101])
    def test_the_statuses_that_carry_no_body(self, status: int) -> None:
        head = parse_response_head(
            f"HTTP/1.1 {status} X\r\nContent-Length: 100\r\n\r\n".encode()
        )
        assert body_framing(head, request_method="GET").length == 0

    def test_a_head_request_has_no_body_whatever_the_length_says(self) -> None:
        head = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
        assert body_framing(head, request_method="HEAD").length == 0

    def test_neither_header_means_read_until_close(self) -> None:
        head = parse_response_head(b"HTTP/1.1 200 OK\r\n\r\n")
        assert body_framing(head, request_method="GET").until_close

    def test_a_malformed_content_length_is_refused(self) -> None:
        head = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5abc\r\n\r\n")
        with pytest.raises(HttpParseError):
            body_framing(head, request_method="GET")


class TestTheChunkedReader:
    def test_it_extracts_the_payload_and_not_the_framing(self) -> None:
        """Feeding a decompressor the chunk headers wrapped around the entity
        would make every chunked response look corrupt and quietly disable the
        decompression cap."""
        reader = ChunkedBodyReader()
        payload = reader.feed(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        assert payload == b"hello world"
        assert reader.complete

    def test_it_survives_arbitrary_chunk_boundaries(self) -> None:
        stream = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        reader = ChunkedBodyReader()
        payload = b"".join(reader.feed(stream[i : i + 1]) for i in range(len(stream)))
        assert payload == b"hello world"
        assert reader.complete

    def test_chunk_extensions_are_ignored(self) -> None:
        reader = ChunkedBodyReader()
        assert reader.feed(b"5;name=value\r\nhello\r\n0\r\n\r\n") == b"hello"

    def test_an_incomplete_stream_is_not_complete(self) -> None:
        reader = ChunkedBodyReader()
        reader.feed(b"5\r\nhel")
        assert not reader.complete

    @pytest.mark.parametrize(
        "stream",
        [
            b"zz\r\nhello\r\n",
            b"ffffffff\r\n",
            b"-5\r\n",
            b"5\r\nhelloXX",
        ],
    )
    def test_a_malformed_stream_is_refused(self, stream: bytes) -> None:
        with pytest.raises(HttpParseError):
            ChunkedBodyReader().feed(stream)

    def test_an_unbounded_size_line_is_refused(self) -> None:
        with pytest.raises(HttpParseError):
            ChunkedBodyReader().feed(b"1" * 200)


class TestRendering:
    def test_it_refuses_to_emit_an_injected_header(self) -> None:
        """The other half of splitting: the gateway must not become the thing
        that writes a second message."""
        with pytest.raises(HttpParseError):
            render_headers("GET / HTTP/1.1", {"x-a": "one\r\nX-Injected: two"})

    def test_it_refuses_an_injected_start_line(self) -> None:
        with pytest.raises(HttpParseError):
            render_headers("GET / HTTP/1.1\r\nX-Injected: 1", {})

    def test_it_refuses_a_header_name_that_is_not_a_token(self) -> None:
        with pytest.raises(HttpParseError):
            render_headers("GET / HTTP/1.1", {"x a": "1"})


class TestTheGatewayRefusesAmbiguousMessages:
    """The parsers above, reached through a real socket."""

    async def test_a_smuggled_request_is_not_relayed(
        self, harness: Harness, origin: Origin
    ) -> None:
        raw = (
            f"POST http://{TARGET_HOST}/ HTTP/1.1\r\n"
            f"host: {TARGET_HOST}\r\n"
            f"x-ilip-egress-token: {harness.token()}\r\n"
            "content-length: 6\r\n"
            "transfer-encoding: chunked\r\n"
            "\r\n"
            "0\r\n\r\nGET http://169.254.169.254/ HTTP/1.1\r\nhost: x\r\n\r\n"
        ).encode()
        response = await harness.request(raw)
        assert not response or status_of(response) != 200
        assert origin.requests == []

    async def test_a_response_that_frames_itself_twice_is_not_relayed(
        self, harness: Harness, origin: Origin
    ) -> None:
        origin.response = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n0\r\n\r\n"
        )
        response = await harness.get()
        assert not response or status_of(response) != 200

    async def test_the_gateway_closes_after_one_exchange(
        self, harness: Harness, origin: Origin
    ) -> None:
        """One exchange per connection: the structural defence. A second request
        pipelined behind the first is never read, so it is never relayed
        unscreened."""
        import asyncio

        reader, writer = await asyncio.open_connection("127.0.0.1", harness.port)
        try:
            token = harness.token()
            first = (
                f"GET http://{TARGET_HOST}/one HTTP/1.1\r\nhost: {TARGET_HOST}\r\n"
                f"x-ilip-egress-token: {token}\r\n\r\n"
            )
            second = (
                f"GET http://169.254.169.254/latest/ HTTP/1.1\r\nhost: x\r\n"
                f"x-ilip-egress-token: {token}\r\n\r\n"
            )
            writer.write((first + second).encode())
            await writer.drain()
            everything = await asyncio.wait_for(reader.read(), 5.0)
        finally:
            writer.close()

        assert everything.count(b"HTTP/1.1") == 1
        assert all(
            host != "169.254.169.254" for host, _ in [(r.host, 0) for r in harness.log.entries]
        )
        assert len(origin.requests) <= 1
