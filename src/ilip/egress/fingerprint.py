"""Outbound header hygiene and the fingerprint profile — SR-EGW-06, SR-EGW-07.

Two requirements that sound like one and are opposites.

**SR-EGW-06 is subtractive.** Nothing that identifies the submitter, the
endpoint, or the organisation may leave the gateway. The target site learns the
gateway's own address and nothing else. That means the proxy-disclosure headers
(``X-Forwarded-For``, ``Forwarded``, ``Via``, ``X-Real-IP``) are removed rather
than appended to, which is the opposite of what a normal reverse proxy does and
is the whole difference between a proxy that serves a user and one that
quarantines a page. It also means the gateway's own control headers — the
per-job egress token above all — are stripped on the way out, because a token
forwarded to the target is a token the target can replay.

**SR-EGW-07 is additive.** What *does* leave has to be a deliberate, stable,
unremarkable profile. A missing ``User-Agent`` or an inconsistent set of
``Sec-CH-UA`` hints is itself a fingerprint — it says "automated analyser", and
a phishing kit that recognises the analyser serves it a benign page (SPEC.md
§14.1 records cloaking as a known limitation, and this is the part of it we can
actually do something about). Stability matters as much as plausibility: a
profile that varies per request is a profile that stands out from every real
browser, which never changes its user agent mid-session.

The profile is declared here rather than in the browser (M5) because the browser
is inside the detonation zone and anything configured there is configured in a
place attacker-controlled code runs. The gateway sets the headers on the way out;
the browser's own values are overwritten, not trusted.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final

__all__ = [
    "DEFAULT_PROFILE",
    "HOP_BY_HOP_HEADERS",
    "IDENTITY_HEADERS",
    "FingerprintProfile",
    "outbound_headers",
]

#: Headers that disclose who asked, or that something asked on someone's behalf.
#: Removed unconditionally, whether the browser set them or an injected script
#: did. ``Authorization`` is in the list because the detonation zone holds no
#: credentials by design (SR-DET-02), so an ``Authorization`` header arriving
#: from it is either an injection or a bug, and forwarding it would be the
#: platform lending its egress identity to a request it did not make.
IDENTITY_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-forwarded-server",
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "x-originating-ip",
        "x-remote-addr",
        "true-client-ip",
        "cf-connecting-ip",
        "via",
        "from",
        "x-ilip-egress-token",
        "x-ilip-job-id",
        "x-ilip-trace-id",
        "x-trace-id",
        "x-request-id",
        "x-correlation-id",
    }
)

#: RFC 9110 §7.6.1. A forward proxy must not relay these; they describe the
#: hop, not the message, and passing them through is how a connection-reuse bug
#: becomes a response-splitting bug.
HOP_BY_HOP_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)

#: Cookies are deliberately **not** stripped, and this is a decision rather than
#: an omission. The detonation profile is created fresh per submission and
#: destroyed after (SR-DET-06), so every cookie on this path was set by the
#: target during the run — it is part of the behaviour under analysis. A
#: credential-harvest flow that carries a session cookie between two hops is
#: exactly what the platform exists to observe, and stripping cookies would
#: break the observation while protecting nothing: there is no user cookie in
#: the zone to protect. The requirement SR-EGW-06 states is "no *user* cookies",
#: and it is met upstream, by never putting one there.
_COOKIES_ARE_KEPT_DELIBERATELY: Final[bool] = True


@dataclass(frozen=True, slots=True)
class FingerprintProfile:
    """The identity ILIP presents to every target it fetches.

    ``timezone`` and the viewport are carried here rather than only in the
    browser configuration because they belong to the same decision — a
    ``User-Agent`` claiming Chrome on Windows alongside a viewport no Windows
    device reports is a mismatch a cloaking kit checks for. M5 reads these when
    it launches the browser context; the gateway enforces the header half now.
    """

    user_agent: str
    accept_language: str
    accept: str
    accept_encoding: str
    timezone: str
    viewport_width: int
    viewport_height: int
    platform: str

    def as_dict(self) -> dict[str, str | int]:
        """The profile as recorded on the run, so an analyst can see what the
        target was shown."""
        return {
            "user_agent": self.user_agent,
            "accept_language": self.accept_language,
            "timezone": self.timezone,
            "viewport_width": self.viewport_width,
            "viewport_height": self.viewport_height,
            "platform": self.platform,
        }


#: A current, extremely common desktop Chrome on Windows. Chosen because the
#: goal is to be uninteresting: the modal visitor to a phishing page is a
#: Windows office worker, and that is who the page should think it is talking to.
DEFAULT_PROFILE: Final[FingerprintProfile] = FingerprintProfile(
    user_agent=(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
    ),
    accept_language="en-US,en;q=0.9",
    accept=(
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    ),
    accept_encoding="gzip, deflate",
    timezone="Europe/London",
    viewport_width=1920,
    viewport_height=1080,
    platform="Windows",
)


def outbound_headers(
    incoming: Mapping[str, str],
    profile: FingerprintProfile = DEFAULT_PROFILE,
    *,
    host: str,
    extra_stripped: Iterable[str] = (),
) -> dict[str, str]:
    """Build the header set that actually leaves the gateway.

    Deny-list for identity and hop-by-hop headers, overwrite for the fingerprint
    ones, pass-through for everything else. Pass-through is the right default
    here and would be the wrong one on an inbound path: these headers are going
    to an attacker-controlled server that may do whatever it likes with them,
    and the risk being managed is disclosure, not injection.
    """
    stripped = IDENTITY_HEADERS | HOP_BY_HOP_HEADERS | {name.lower() for name in extra_stripped}

    headers: dict[str, str] = {}
    for name, value in incoming.items():
        lowered = name.lower()
        if lowered in stripped:
            continue
        if lowered in _PROFILE_CONTROLLED:
            continue
        if lowered == "host":
            continue
        headers[lowered] = value

    # `Host` is the screened name, never whatever the client asked for. A
    # request pinned to one address carrying another site's Host header is the
    # shape of a virtual-host confusion attack, and the gateway is the component
    # that must not be confused.
    headers["host"] = host
    headers["user-agent"] = profile.user_agent
    headers["accept-language"] = profile.accept_language
    headers.setdefault("accept", profile.accept)
    headers["accept-encoding"] = profile.accept_encoding
    return headers


#: Set from the profile on every request, so any inbound value is discarded
#: rather than merged.
_PROFILE_CONTROLLED: Final[frozenset[str]] = frozenset(
    {"user-agent", "accept-language", "accept-encoding"}
)
