"""One reading of an IP address literal, shared by intake and by the gateway.

``http://2130706433/``, ``http://0177.0.0.1/``, ``http://0x7f.1/`` and
``http://127.1/`` all reach 127.0.0.1 through a browser's parser. None of them is
an address to :func:`ipaddress.ip_address`, and a filter that asks that function
concludes they are hostnames — at which point the loopback check has been skipped
and whether the connection happens comes down to what ``getaddrinfo`` decides to
do with the string.

This module is where those spellings are folded, and it lives in ``core``
because **two** components need the same answer and neither may be the authority
for the other. :mod:`ilip.intake.urls` uses it to produce one canonical spelling
per submitted URL, so dedup and the rate limiter cannot be outrun by re-spelling
the host. :mod:`ilip.egress.policy` uses it because a redirect is not a
submission and never passed through intake — a 302 to ``http://0x7f000001/`` has
to be recognised at the gateway or not at all.

Two implementations of this would eventually be one implementation and one bug,
and the bug would be in whichever copy was not the one being read during review.
"""

from __future__ import annotations

import ipaddress

__all__ = ["IpAddress", "parse_ip_literal"]

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_ip_literal(host: str) -> IpAddress | None:
    """The address ``host`` denotes, or ``None`` if it is not an address at all.

    Accepts every IPv4 spelling a browser accepts, the bracketed and unbracketed
    IPv6 forms, and nothing else. A ``None`` return means "treat this as a
    hostname and resolve it", which is the only other possibility.
    """
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if not candidate:
        return None

    if ":" in candidate:
        try:
            return ipaddress.IPv6Address(candidate)
        except ValueError:
            return None

    return _parse_ipv4(candidate)


def _parse_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Dotted-quad, integer, octal, hex, and the short forms.

    RFC 3986 only blesses the dotted quad. ``inet_aton`` — which is what the C
    library behind every browser and every ``getaddrinfo`` call actually uses —
    accepts one to four parts, each in decimal, octal or hex, with the last part
    absorbing all remaining bytes. That is the behaviour to match, because that
    is the behaviour of the thing that will make the connection.
    """
    parts = host.split(".")
    if len(parts) > 4 or not all(parts):
        return None

    values: list[int] = []
    for part in parts:
        lowered = part.lower()
        try:
            if lowered.startswith("0x"):
                if len(lowered) == 2:
                    return None
                values.append(int(lowered, 16))
            elif part.startswith("0") and len(part) > 1:
                values.append(int(part, 8))
            elif part.isdigit():
                values.append(int(part))
            else:
                return None
        except ValueError:
            return None

    packed = 0
    trailing_width = 4 - (len(values) - 1)
    for index, value in enumerate(values):
        width = trailing_width if index == len(values) - 1 else 1
        if value < 0 or value >= 1 << (8 * width):
            return None
        packed = (packed << (8 * width)) | value

    try:
        return ipaddress.IPv4Address(packed)
    except (ipaddress.AddressValueError, ValueError):  # pragma: no cover - width-checked
        return None
