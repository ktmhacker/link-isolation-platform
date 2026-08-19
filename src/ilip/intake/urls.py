"""URL canonicalisation and the scheme allowlist — SR-API-08, SPEC.md §5 step 4.

This module decides what a URL *is* before anything else in the platform gets an
opinion about it. Three jobs, and they are not the same job:

**Rejecting what must never be detonated.** The scheme allowlist is ``http`` and
``https`` and nothing else. ``javascript:``, ``data:``, ``file:``, ``ftp:`` and
the rest are refused here rather than filtered later, because every one of them
means something different to a browser than to a URL parser, and a system that
forwards them to a real Chromium is a system that has outsourced its allowlist
to the attacker's choice of scheme.

**Producing one spelling per resource.** ``HTTP://Example.COM:80/a/./b/../c`` and
``http://example.com/a/c`` are the same fetch. If they hash differently, dedup
misses, the rate limiter counts one flood as many distinct URLs, and the same
page is detonated as often as an attacker can find new spellings for it. The
canonical form is therefore the *only* thing hashed, rate-limited, or enqueued.

**Refusing to be a place where two parsers disagree.** Almost every URL filter
bypass is a difference of opinion between the validator and the fetcher.
Everything that can carry a second interpretation is normalised or rejected —
percent-encoding, dot segments, non-dotted-quad IPv4 spellings, IDN, a trailing
dot on the host, an embedded ``user:pass@``. What is left is a string with one
reading.

**Userinfo is stripped, not accepted and not rejected.** ``https://paypal.com@evil.tld``
is a classic deception and is exactly the kind of link this platform exists to
analyse, so refusing it outright would blind the product to its own use case.
But the userinfo half is also, sometimes, a real credential — and a real
credential must not reach the detonation zone, an artifact store, or a log line.
So it is removed from the canonical URL, redacted out of the stored raw URL, and
recorded as a flag. The browser would not have sent it to the origin as part of
the request line either, so the canonical form is what the click would actually
have fetched.

What this module deliberately does *not* do is decide whether the host is
reachable, private, or hostile. DNS resolution and IP policy belong to the
egress gateway (M4, SR-EGW-*), where they can be applied to *every* redirect
rather than only to the first URL. A private-range check here would be a check
an attacker skips with one 302.
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import re
import string
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_MAX_URL_LENGTH",
    "CanonicalUrl",
    "RejectionReason",
    "UrlRejected",
    "canonicalise",
]

#: SPEC.md §5 step 4. Not configurable: a deployment that could add a scheme
#: could add ``file``.
ALLOWED_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})

#: Browsers vary between about 32k and 2M; the practical limit for a *link a
#: human clicked* is far lower, and the cap is a DoS control, not a
#: compatibility one. Configurable via ``ILIP_MAX_URL_LENGTH``.
DEFAULT_MAX_URL_LENGTH: Final[int] = 2048

#: DNS limits, and the reason a host longer than this cannot resolve anyway.
_MAX_HOST_LENGTH: Final[int] = 253
_MAX_LABEL_LENGTH: Final[int] = 63

_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}

_UNRESERVED: Final[frozenset[str]] = frozenset(string.ascii_letters + string.digits + "-._~")
_SUB_DELIMS: Final[str] = "!$&'()*+,;="
_PATH_SAFE: Final[frozenset[str]] = frozenset(_UNRESERVED | set(_SUB_DELIMS) | set(":@/"))
_QUERY_SAFE: Final[frozenset[str]] = frozenset(_PATH_SAFE | set("?"))

_HEX: Final[frozenset[str]] = frozenset(string.hexdigits)

#: Anything in the C0/C1 ranges, plus space and DEL. Present in a submitted URL
#: it is either a smuggling attempt or a mangled copy-paste, and both should
#: stop here rather than be silently repaired into something fetchable.
_FORBIDDEN_CHARS: Final[re.Pattern[str]] = re.compile(r"[\x00-\x20\x7f-\x9f]")

_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


class RejectionReason(enum.StrEnum):
    """Why a URL was refused.

    Coarse on purpose. The reason is returned to the submitter, who supplied the
    input and therefore learns nothing from it that they did not already know —
    but it is also written to the audit log, and a reason that quoted the input
    back would make the log a replay of attacker-controlled text.
    """

    empty = "empty"
    too_long = "too_long"
    forbidden_characters = "forbidden_characters"
    scheme_not_allowed = "scheme_not_allowed"
    malformed = "malformed"
    host_missing = "host_missing"
    host_invalid = "host_invalid"
    host_too_long = "host_too_long"
    port_invalid = "port_invalid"


class UrlRejected(ValueError):
    """A submitted URL did not survive validation."""

    def __init__(self, reason: RejectionReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class CanonicalUrl:
    """One URL, in the single spelling the rest of the platform uses."""

    #: The submitted URL with any userinfo replaced. Retained so an analyst can
    #: see what the user was actually shown.
    raw_redacted: str
    canonical: str
    #: SHA-256 of :attr:`canonical`. The dedup and rate-limit key.
    sha256: str
    scheme: str
    #: A-label (punycode) form. What DNS will be asked for.
    host: str
    port: int | None
    #: The user-visible host before IDNA encoding, when it differed.
    unicode_host: str | None
    had_userinfo: bool
    is_ip_literal: bool


def canonicalise(url: str, *, max_length: int = DEFAULT_MAX_URL_LENGTH) -> CanonicalUrl:
    """Validate and canonicalise a submitted URL, or raise :class:`UrlRejected`.

    The length cap is applied to the *input* before parsing. Parsing first would
    mean doing IDNA and percent-decoding work on an unbounded string, which
    turns a validation function into a denial-of-service surface.
    """
    candidate = url.strip()
    if not candidate:
        raise UrlRejected(RejectionReason.empty)
    if len(candidate) > max_length:
        raise UrlRejected(RejectionReason.too_long)
    if _FORBIDDEN_CHARS.search(candidate):
        raise UrlRejected(RejectionReason.forbidden_characters)
    try:
        candidate.encode("utf-8")
    except UnicodeEncodeError as exc:
        # A lone surrogate. Python will carry one in a `str` — it arrives from a
        # `surrogateescape` decode of undecodable bytes, which is exactly how a
        # URL that was never valid UTF-8 reaches this function — but it cannot be
        # encoded back, and every percent-encoder downstream raises on it. Caught
        # once, here, rather than as an unhandled `UnicodeEncodeError` from
        # whichever component happens to contain it.
        raise UrlRejected(RejectionReason.malformed) from exc

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise UrlRejected(RejectionReason.malformed) from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UrlRejected(RejectionReason.scheme_not_allowed)

    # `urlsplit` is lenient about the authority; `netloc` is whatever sat
    # between `//` and the first `/?#`. Anything that is not exactly
    # [userinfo@]host[:port] is refused rather than interpreted.
    userinfo, _, hostport = parts.netloc.rpartition("@")
    had_userinfo = bool(_) and bool(parts.netloc)
    if "@" in hostport:
        raise UrlRejected(RejectionReason.malformed)

    host, port = _split_host_port(hostport)
    normalised_host, unicode_host, is_ip_literal = _normalise_host(host)

    if port is not None and _DEFAULT_PORTS.get(scheme) == port:
        port = None

    authority = (
        f"[{normalised_host}]" if is_ip_literal and ":" in normalised_host else normalised_host
    )
    if port is not None:
        authority = f"{authority}:{port}"

    path = _normalise_path(parts.path)
    query = _normalise_percent(parts.query, safe=_QUERY_SAFE)

    canonical = f"{scheme}://{authority}{path}"
    if query:
        canonical = f"{canonical}?{query}"
    # A bare trailing `?` is dropped with the empty query it introduces. It
    # names the same resource, and no parser this URL will meet distinguishes
    # the two — including `urlsplit`, which is why it could not be preserved
    # here even if it were worth preserving.

    # The fragment is gone, and its absence is not an oversight: it is never
    # transmitted to the origin, so two URLs differing only by fragment are the
    # same fetch and must not be detonated twice.

    if len(canonical) > max_length:
        raise UrlRejected(RejectionReason.too_long)

    redacted = candidate
    if had_userinfo and userinfo:
        redacted = candidate.replace(f"{userinfo}@", "<redacted>@", 1)

    return CanonicalUrl(
        raw_redacted=redacted,
        canonical=canonical,
        sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        scheme=scheme,
        host=normalised_host,
        port=port,
        unicode_host=unicode_host,
        had_userinfo=had_userinfo,
        is_ip_literal=is_ip_literal,
    )


def _split_host_port(hostport: str) -> tuple[str, int | None]:
    """Separate host and port, handling the bracketed IPv6 form."""
    if not hostport:
        raise UrlRejected(RejectionReason.host_missing)

    if hostport.startswith("["):
        closing = hostport.find("]")
        if closing < 0:
            raise UrlRejected(RejectionReason.host_invalid)
        host = hostport[1:closing]
        remainder = hostport[closing + 1 :]
        if not remainder:
            return host, None
        if not remainder.startswith(":"):
            raise UrlRejected(RejectionReason.host_invalid)
        return host, _parse_port(remainder[1:])

    host, separator, port_text = hostport.partition(":")
    if not separator:
        return host, None
    return host, _parse_port(port_text)


def _parse_port(text: str) -> int:
    # Rejected rather than defaulted. An unparseable port means the submitter
    # and the fetcher would disagree about which service is being asked, and a
    # guess here is a guess in the attacker's favour half the time.
    if not text.isdigit():
        raise UrlRejected(RejectionReason.port_invalid)
    port = int(text)
    if not 1 <= port <= 65535:
        raise UrlRejected(RejectionReason.port_invalid)
    return port


def _normalise_host(host: str) -> tuple[str, str | None, bool]:
    """Return ``(canonical_host, unicode_host_if_different, is_ip_literal)``."""
    if not host:
        raise UrlRejected(RejectionReason.host_missing)

    # A trailing dot is a legal fully-qualified name and resolves identically.
    # Keeping it would give one host two canonical forms, which is one more
    # than dedup can cope with.
    host = host.rstrip(".")
    if not host:
        raise UrlRejected(RejectionReason.host_invalid)

    if ":" in host:
        try:
            return ipaddress.IPv6Address(host).compressed, None, True
        except ValueError as exc:
            raise UrlRejected(RejectionReason.host_invalid) from exc

    ipv4 = _normalise_ipv4(host)
    if ipv4 is not None:
        return ipv4, None, True

    lowered = host.lower()
    try:
        encoded = lowered.encode("idna").decode("ascii")
    except UnicodeError:
        # Also catches an empty label (`a..b`) and an over-long one, both of
        # which `idna` refuses.
        raise UrlRejected(RejectionReason.host_invalid) from None

    if len(encoded) > _MAX_HOST_LENGTH:
        raise UrlRejected(RejectionReason.host_too_long)
    for label in encoded.split("."):
        if not label or len(label) > _MAX_LABEL_LENGTH or not _LABEL_PATTERN.match(label):
            raise UrlRejected(RejectionReason.host_invalid)

    return encoded, (lowered if encoded != lowered else None), False


def _normalise_ipv4(host: str) -> str | None:
    """Dotted-quad form for any IPv4 spelling, or ``None`` if this is not one.

    ``http://2130706433/``, ``http://0x7f.1/`` and ``http://0177.0.0.1/`` all
    reach 127.0.0.1 through a browser's parser but are not addresses to Python's.
    Left alone they would be treated as hostnames — one canonical form per
    spelling, and an IP policy in M4 that never sees an IP.
    """
    parts = host.split(".")
    if len(parts) > 4 or not all(parts):
        return None

    values: list[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                values.append(int(part, 16))
            elif part.startswith("0") and len(part) > 1:
                values.append(int(part, 8))
            elif part.isdigit():
                values.append(int(part))
            else:
                return None
        except ValueError:
            return None

    # The last component absorbs the remaining bytes: `127.1` is 127.0.0.1.
    packed = 0
    trailing_width = 4 - (len(values) - 1)
    for index, value in enumerate(values):
        width = trailing_width if index == len(values) - 1 else 1
        if value >= 1 << (8 * width):
            return None
        packed = (packed << (8 * width)) | value

    try:
        return str(ipaddress.IPv4Address(packed))
    except (ipaddress.AddressValueError, ValueError):
        return None


def _normalise_path(path: str) -> str:
    """Percent-normalise, then remove dot segments (RFC 3986 §5.2.4)."""
    normalised = _normalise_percent(path, safe=_PATH_SAFE)
    if not normalised:
        return "/"
    if not normalised.startswith("/"):
        normalised = f"/{normalised}"
    return _remove_dot_segments(normalised)


def _remove_dot_segments(path: str) -> str:
    """Resolve ``.`` and ``..`` without consulting the server.

    Done on the *encoded* path, so a `%2e%2e` that was already decoded to `..`
    by :func:`_normalise_percent` is resolved here rather than surviving to be
    resolved by whatever parses the URL next.
    """
    output: list[str] = []
    for segment in path.split("/"):
        if segment == ".":
            continue
        if segment == "..":
            if output and output[-1] != "":
                output.pop()
            continue
        output.append(segment)
    resolved = "/".join(output)
    if not resolved.startswith("/"):
        resolved = f"/{resolved}"
    # `/a/..` and `/a/../` both denote the directory; keep the trailing slash
    # the original implied rather than inventing or dropping one.
    if path.endswith(("/.", "/..")) and not resolved.endswith("/"):
        resolved = f"{resolved}/"
    return resolved


def _normalise_percent(component: str, *, safe: frozenset[str]) -> str:
    """One percent-encoding per character.

    Unreserved characters are decoded (``%7E`` → ``~``); everything else keeps
    its escape with the hex digits uppercased. Reserved characters are *not*
    decoded — ``%2F`` in a path segment is a literal slash inside the segment
    and decoding it would change which resource is named, which is precisely the
    normalisation bug that turns a path filter into a path traversal.
    """
    out: list[str] = []
    index = 0
    length = len(component)
    while index < length:
        char = component[index]
        if char == "%":
            escape = component[index + 1 : index + 3]
            if len(escape) == 2 and escape[0] in _HEX and escape[1] in _HEX:
                byte = int(escape, 16)
                decoded = chr(byte)
                if decoded in _UNRESERVED:
                    out.append(decoded)
                else:
                    out.append(f"%{escape.upper()}")
                index += 3
                continue
            # A stray `%` is encoded rather than passed through: left as-is it
            # would be re-read as an escape by the next parser along.
            out.append("%25")
            index += 1
            continue
        if char in safe:
            out.append(char)
        else:
            out.extend(f"%{byte:02X}" for byte in char.encode("utf-8"))
        index += 1
    return "".join(out)
