"""Just enough HTTP/1.1 to be a forward proxy — parsing only, no policy.

Separated from :mod:`ilip.egress.proxy` because these functions are where a
proxy gets response-splitting and request-smuggling bugs, and they are much
easier to reason about — and to fuzz — with no sockets in the file.

Two rules run through all of it:

**Refuse rather than repair.** Every smuggling attack is two parsers disagreeing
about where a message ends. A header line with an embedded newline, a message
with both ``Content-Length`` and ``Transfer-Encoding``, two ``Content-Length``
headers with different values — each has an "obvious" interpretation, and taking
it is how the gateway and the browser end up reading different messages out of
one stream. All of them raise here.

**Bound everything before reading it.** The peer is the target site, which chose
how much to send and how slowly. A header block is read with a cap; a chunk size
is parsed with a cap; a line is read with a cap.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

__all__ = [
    "MAX_HEADER_BYTES",
    "ChunkedBodyReader",
    "HttpParseError",
    "RequestHead",
    "ResponseHead",
    "body_framing",
    "parse_request_head",
    "parse_response_head",
    "render_headers",
]

#: A request or response head larger than this is not a message, it is an
#: attempt to make the gateway hold memory on the peer's behalf.
MAX_HEADER_BYTES: Final[int] = 64 * 1024
MAX_HEADER_COUNT: Final[int] = 200
#: RFC 9110 leaves chunk sizes unbounded. 16 MiB per chunk is far above anything
#: a real server emits and far below anything that matters as an allocation.
MAX_CHUNK_SIZE: Final[int] = 16 * 1024 * 1024

_TOKEN: Final[re.Pattern[str]] = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
#: RFC 9110 §5.5: field values are visible ASCII plus space and tab. Anything
#: else — a bare CR, a NUL, a raw newline — is a splitting attempt.
_FIELD_VALUE: Final[re.Pattern[str]] = re.compile(r"^[\t\x20-\x7e\x80-\xff]*$")


class HttpParseError(ValueError):
    """The message could not be read with exactly one interpretation."""


@dataclass(frozen=True, slots=True)
class RequestHead:
    method: str
    target: str
    version: str
    headers: tuple[tuple[str, str], ...]

    def get(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key == lowered:
                return value
        return None

    def as_dict(self) -> dict[str, str]:
        """Later duplicates lose, matching what :func:`parse_request_head`
        already refused for the headers where it matters."""
        return dict(self.headers)


@dataclass(frozen=True, slots=True)
class ResponseHead:
    version: str
    status: int
    phrase: str
    headers: tuple[tuple[str, str], ...]

    def get(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key == lowered:
                return value
        return None


#: Duplicates of these change where the message ends, so two of them is an
#: ambiguity rather than a list.
_SINGLETON_HEADERS: Final[frozenset[str]] = frozenset(
    {"content-length", "transfer-encoding", "host"}
)


def _parse_headers(lines: list[str]) -> tuple[tuple[str, str], ...]:
    if len(lines) > MAX_HEADER_COUNT:
        raise HttpParseError("too many header fields")

    headers: list[tuple[str, str]] = []
    seen: dict[str, str] = {}
    for line in lines:
        if line[:1] in (" ", "\t"):
            # Obsolete line folding. Deprecated by RFC 9110 §5.2 and a reliable
            # smuggling primitive, because implementations disagree about
            # whether the continuation belongs to the previous field.
            raise HttpParseError("obsolete line folding")
        name, separator, value = line.partition(":")
        if not separator or not _TOKEN.match(name):
            raise HttpParseError("malformed header field")
        lowered = name.lower()
        stripped = value.strip(" \t")
        if not _FIELD_VALUE.match(stripped):
            raise HttpParseError("control character in header value")
        if lowered in _SINGLETON_HEADERS:
            if lowered in seen and seen[lowered] != stripped:
                raise HttpParseError(f"conflicting {lowered} headers")
            seen[lowered] = stripped
        headers.append((lowered, stripped))
    return tuple(headers)


def parse_request_head(raw: bytes) -> RequestHead:
    text = _decode_head(raw)
    lines = text.split("\r\n")
    request_line = lines[0]
    parts = request_line.split(" ")
    if len(parts) != 3:
        raise HttpParseError("malformed request line")
    method, target, version = parts
    if not _TOKEN.match(method):
        raise HttpParseError("malformed method")
    if not version.startswith("HTTP/1."):
        # HTTP/2 and HTTP/3 do not arrive over this socket in plaintext, and
        # HTTP/0.9 has no headers to screen.
        raise HttpParseError("unsupported HTTP version")
    if not target or " " in target:
        raise HttpParseError("malformed request target")
    return RequestHead(
        method=method,
        target=target,
        version=version,
        headers=_parse_headers([line for line in lines[1:] if line]),
    )


def parse_response_head(raw: bytes) -> ResponseHead:
    text = _decode_head(raw)
    lines = text.split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1."):
        raise HttpParseError("malformed status line")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise HttpParseError("malformed status code") from exc
    if not 100 <= status <= 599:
        raise HttpParseError("status code out of range")
    return ResponseHead(
        version=parts[0],
        status=status,
        phrase=parts[2] if len(parts) > 2 else "",
        headers=_parse_headers([line for line in lines[1:] if line]),
    )


def _decode_head(raw: bytes) -> str:
    if len(raw) > MAX_HEADER_BYTES:
        raise HttpParseError("header block too large")
    body = raw[:-4] if raw.endswith(b"\r\n\r\n") else raw
    if b"\n" in body.replace(b"\r\n", b""):
        # A bare LF as a line terminator. Some servers accept it and some do
        # not, which is the entire mechanism of CL.TE smuggling.
        raise HttpParseError("bare newline in header block")
    try:
        return body.decode("latin-1")
    except UnicodeDecodeError as exc:  # pragma: no cover - latin-1 decodes all
        raise HttpParseError("undecodable header block") from exc


def render_headers(start_line: str, headers: dict[str, str]) -> bytes:
    """Serialise a head, refusing anything that would inject a second message."""
    if "\r" in start_line or "\n" in start_line:
        raise HttpParseError("control character in start line")
    parts = [start_line]
    for name, value in headers.items():
        if not _TOKEN.match(name) or not _FIELD_VALUE.match(value):
            raise HttpParseError(f"unsendable header field: {name}")
        parts.append(f"{name}: {value}")
    return ("\r\n".join(parts) + "\r\n\r\n").encode("latin-1")


@dataclass(frozen=True, slots=True)
class BodyFraming:
    """How to know where this message's body ends."""

    chunked: bool
    length: int | None
    #: True when neither framing header is present and the body therefore runs
    #: until the connection closes.
    until_close: bool


def body_framing(head: ResponseHead, *, request_method: str) -> BodyFraming:
    """RFC 9112 §6.3, with the ambiguous combinations refused rather than ranked."""
    transfer_encoding = head.get("transfer-encoding")
    content_length = head.get("content-length")

    if transfer_encoding and content_length:
        # The specification says to ignore Content-Length. Implementations
        # disagree in practice, and a disagreement here is request smuggling.
        raise HttpParseError("both transfer-encoding and content-length")

    if head.status in (204, 304) or 100 <= head.status < 200 or request_method == "HEAD":
        return BodyFraming(chunked=False, length=0, until_close=False)

    if transfer_encoding:
        if transfer_encoding.strip().lower() != "chunked":
            raise HttpParseError(f"unsupported transfer-encoding: {transfer_encoding}")
        return BodyFraming(chunked=True, length=None, until_close=False)

    if content_length is not None:
        if not content_length.isdigit():
            raise HttpParseError("malformed content-length")
        return BodyFraming(chunked=False, length=int(content_length), until_close=False)

    return BodyFraming(chunked=False, length=None, until_close=True)


class ChunkedBodyReader:
    """Extracts payload bytes from a chunked stream, incrementally.

    The gateway relays the raw stream untouched — framing included — and uses
    this only to find the payload inside it, so the decompression meter measures
    the entity body rather than the chunk headers wrapped around it. Feeding a
    decompressor the framing bytes would make every chunked response look
    corrupt and quietly disable the control (SR-EGW-10).
    """

    __slots__ = ("_buffer", "_complete", "_remaining", "_state")

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._state = "size"
        self._remaining = 0
        self._complete = False

    @property
    def complete(self) -> bool:
        return self._complete

    def feed(self, data: bytes) -> bytes:
        """Return the payload bytes contained in ``data``."""
        self._buffer.extend(data)
        payload = bytearray()
        while True:
            if self._state == "size":
                index = self._buffer.find(b"\r\n")
                if index < 0:
                    if len(self._buffer) > 64:
                        raise HttpParseError("oversized chunk size line")
                    break
                line = bytes(self._buffer[:index])
                del self._buffer[: index + 2]
                size_text = line.split(b";", 1)[0].strip()
                try:
                    size = int(size_text, 16)
                except ValueError as exc:
                    raise HttpParseError("malformed chunk size") from exc
                if size < 0 or size > MAX_CHUNK_SIZE:
                    raise HttpParseError("chunk size out of range")
                if size == 0:
                    self._complete = True
                    self._state = "done"
                    break
                self._remaining = size
                self._state = "data"
            elif self._state == "data":
                take = min(self._remaining, len(self._buffer))
                if not take:
                    break
                payload.extend(self._buffer[:take])
                del self._buffer[:take]
                self._remaining -= take
                if self._remaining == 0:
                    self._state = "trailer"
            elif self._state == "trailer":
                if len(self._buffer) < 2:
                    break
                if bytes(self._buffer[:2]) != b"\r\n":
                    raise HttpParseError("missing chunk terminator")
                del self._buffer[:2]
                self._state = "size"
            else:
                break
        return bytes(payload)
