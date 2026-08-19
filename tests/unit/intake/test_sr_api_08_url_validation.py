"""URL canonicalisation, the scheme allowlist, and the length caps — SR-API-08.

M3's done-when: *the malformed-URL corpus is handled without crashes or
bypasses.* Two halves, and the second is the one that matters:

* **No crashes.** :class:`TestTheMalformedCorpusNeverCrashes` drives a corpus of
  hostile and merely broken URLs through the canonicaliser and asserts that each
  one either produces a canonical URL or raises :class:`UrlRejected`. Nothing
  else — no ``AttributeError`` from an unexpected ``None``, no ``UnicodeError``
  escaping from the IDNA encoder.
* **No bypasses.** A canonicaliser that never crashes but lets two spellings of
  one URL through has not helped: dedup misses, the rate limiter counts one
  flood as many URLs, and the detonation fetches something the validator never
  looked at. So the equivalence tests below assert that spellings which reach
  the same resource produce the *same* canonical string.
"""

from __future__ import annotations

from typing import ClassVar

import pytest

from ilip.intake.urls import (
    ALLOWED_SCHEMES,
    CanonicalUrl,
    RejectionReason,
    UrlRejected,
    canonicalise,
)

pytestmark = pytest.mark.security


class TestTheSchemeAllowlist:
    """http and https, and nothing else (SPEC.md §5 step 4)."""

    @pytest.mark.parametrize(
        "url",
        [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "file:///etc/passwd",
            "ftp://ftp.example.com/x",
            "gopher://example.com/",
            "chrome://settings",
            "view-source:https://example.com",
            "intent://scan#Intent;scheme=zxing;end",
            "vbscript:msgbox(1)",
        ],
    )
    def test_a_non_http_scheme_is_refused(self, url: str) -> None:
        with pytest.raises(UrlRejected) as raised:
            canonicalise(url)
        assert raised.value.reason is RejectionReason.scheme_not_allowed

    def test_the_allowlist_is_exactly_two_schemes(self) -> None:
        """Not configurable, and asserted so. A deployment that could add a
        scheme could add `file`."""
        assert frozenset({"http", "https"}) == ALLOWED_SCHEMES

    @pytest.mark.parametrize("url", ["HTTP://example.com/", "HttPs://example.com/"])
    def test_the_scheme_is_matched_case_insensitively(self, url: str) -> None:
        assert canonicalise(url).scheme in ALLOWED_SCHEMES


class TestTheLengthCaps:
    def test_an_over_long_url_is_refused(self) -> None:
        url = "https://example.com/" + "a" * 4000
        with pytest.raises(UrlRejected) as raised:
            canonicalise(url, max_length=2048)
        assert raised.value.reason is RejectionReason.too_long

    def test_the_cap_is_applied_before_parsing(self) -> None:
        """A megabyte of text must not be IDNA-encoded and percent-scanned on
        its way to being rejected — that turns validation into a DoS surface."""
        url = "https://" + "é" * 500_000 + ".example/"
        with pytest.raises(UrlRejected) as raised:
            canonicalise(url, max_length=2048)
        assert raised.value.reason is RejectionReason.too_long

    def test_a_host_longer_than_dns_allows_is_refused(self) -> None:
        host = ".".join(["a" * 60] * 6)
        with pytest.raises(UrlRejected) as raised:
            canonicalise(f"https://{host}/")
        assert raised.value.reason in (
            RejectionReason.host_too_long,
            RejectionReason.host_invalid,
        )

    def test_a_label_longer_than_63_octets_is_refused(self) -> None:
        with pytest.raises(UrlRejected):
            canonicalise("https://" + "a" * 64 + ".example/")


class TestOneSpellingPerResource:
    """Two URLs that fetch the same thing must canonicalise identically.

    Each pair below is a real bypass if it produces two different strings: the
    second spelling gets a fresh detonation, a fresh dedup entry, and — for a
    caller trying to outrun the rate limiter — a fresh URL to submit.
    """

    @pytest.mark.parametrize(
        ("left", "right"),
        [
            ("http://example.com/a", "http://EXAMPLE.com/a"),
            ("http://example.com/a", "http://example.com.:80/a"),
            ("https://example.com/a", "https://example.com:443/a"),
            ("http://example.com/a/./b", "http://example.com/a/b"),
            ("http://example.com/a/../b", "http://example.com/b"),
            ("http://example.com/a", "http://example.com/a#fragment"),
            ("http://example.com/~u", "http://example.com/%7Eu"),
            ("http://example.com/%7eu", "http://example.com/%7Eu"),
            ("http://example.com/", "http://example.com"),
            ("http://127.0.0.1/", "http://2130706433/"),
            ("http://127.0.0.1/", "http://0177.0.0.1/"),
            ("http://127.0.0.1/", "http://0x7f.0.0.1/"),
            ("http://127.0.0.1/", "http://127.1/"),
            ("http://xn--e1afmkfd.xn--p1ai/", "http://пример.рф/"),
            ("https://[::1]/a", "https://[0:0:0:0:0:0:0:1]/a"),
        ],
    )
    def test_equivalent_urls_share_one_canonical_form(self, left: str, right: str) -> None:
        assert canonicalise(left).canonical == canonicalise(right).canonical
        assert canonicalise(left).sha256 == canonicalise(right).sha256

    @pytest.mark.parametrize(
        ("left", "right"),
        [
            # A reserved character that happens to be encoded is *not* the same
            # resource as the literal delimiter. Decoding %2F here is the
            # normalisation bug that turns a path filter into a traversal.
            ("http://example.com/a%2Fb", "http://example.com/a/b"),
            # Query order is meaningful to the application being fetched.
            ("http://example.com/?a=1&b=2", "http://example.com/?b=2&a=1"),
            ("http://example.com/a", "https://example.com/a"),
            ("http://example.com/a", "http://example.com/A"),
        ],
    )
    def test_different_resources_stay_different(self, left: str, right: str) -> None:
        assert canonicalise(left).canonical != canonicalise(right).canonical


class TestUserinfoIsStrippedAndRecorded:
    """``https://paypal.com@evil.tld`` — the deception this platform exists to see.

    Rejecting it would blind the product to its own use case. Keeping it would
    put a possible credential into the detonation zone, the artifact store and
    the logs. So it is removed from the canonical URL, redacted out of the
    stored raw URL, and flagged.
    """

    def test_the_canonical_url_points_at_the_real_host(self) -> None:
        result = canonicalise("https://paypal.com@evil.tld/login")
        assert result.canonical == "https://evil.tld/login"
        assert result.host == "evil.tld"

    def test_the_deception_is_flagged(self) -> None:
        assert canonicalise("https://paypal.com@evil.tld/x").had_userinfo is True
        assert canonicalise("https://evil.tld/x").had_userinfo is False

    def test_a_password_never_survives_into_the_stored_url(self) -> None:
        result = canonicalise("https://admin:hunter2@intranet.example/x")
        assert "hunter2" not in result.raw_redacted
        assert "hunter2" not in result.canonical
        assert "<redacted>@" in result.raw_redacted


class TestTheMalformedCorpusNeverCrashes:
    """Every entry either canonicalises or raises UrlRejected. Nothing else.

    The corpus is the point: these are the inputs that produce an
    ``AttributeError`` on ``None``, an unhandled ``UnicodeError`` out of the
    IDNA codec, or an ``IndexError`` in a hand-rolled parser.
    """

    CORPUS: ClassVar[list[str]] = [
        "",
        " ",
        "\n",
        "http://",
        "http:///path",
        "http://:80/",
        "http://[/",
        "http://[::1/",
        "http://]::1[/",
        "http://a..b/",
        "http://.example.com/",
        "http://example..com/",
        "http://exa mple.com/",
        "http://example.com:/",
        "http://example.com:0/",
        "http://example.com:65536/",
        "http://example.com:abc/",
        "http://example.com:-1/",
        "http://user@@example.com/",
        "http://example.com/%",
        "http://example.com/%zz",
        "http://example.com/%2",
        "http://example.com/\udcff",
        "http://example.com/a\x00b",
        "http://example.com/a\rb",
        "http://example.com/a\nb",
        "http://example.com/a\tb",
        "https://example.com/" + "../" * 200,
        "https://" + "a." * 200 + "example/",
        "https:// .example/",
        "https://ｅxample.com/",  # noqa: RUF001 - a fullwidth "e"; the homograph is the case
        "//example.com/protocol-relative",
        "example.com/no-scheme",
        "https:example.com",
        "https://example.com\\@evil.tld/",
        "http://аpple.com/",  # noqa: RUF001 - a Cyrillic "a"; the homograph is the case
        "http://example.com/?q=%00",
        "http://[fe80::1%25eth0]/",
        "http://999.999.999.999/",
        "http://0x100.0.0.1/",
        "http://1.2.3.4.5/",
    ]

    @pytest.mark.parametrize("url", CORPUS, ids=lambda u: repr(u)[:48])
    def test_it_is_either_canonical_or_refused(self, url: str) -> None:
        try:
            result = canonicalise(url)
        except UrlRejected as exc:
            assert isinstance(exc.reason, RejectionReason)
            return
        assert isinstance(result, CanonicalUrl)
        # If it survived, it survived as something reachable and unambiguous.
        assert result.scheme in ALLOWED_SCHEMES
        assert result.host
        assert result.canonical.startswith(f"{result.scheme}://")
        assert len(result.sha256) == 64

    @pytest.mark.parametrize(
        "url",
        [
            "http://example.com/a\rb",
            "http://example.com/a\nb",
            "http://example.com/a\x00b",
            "http://exa mple.com/",
        ],
    )
    def test_control_characters_are_refused_not_repaired(self, url: str) -> None:
        """Refused rather than stripped. A URL containing a newline is either a
        smuggling attempt or a mangled paste, and quietly repairing it into
        something fetchable makes the platform the attacker's parser of choice.
        """
        with pytest.raises(UrlRejected) as raised:
            canonicalise(url)
        assert raised.value.reason is RejectionReason.forbidden_characters

    def test_a_traversal_cannot_escape_the_root(self) -> None:
        result = canonicalise("https://example.com/" + "../" * 50 + "etc/passwd")
        assert result.canonical == "https://example.com/etc/passwd"


class TestWhatCanonicalisationDeliberatelyDoesNotDo:
    def test_a_private_address_is_not_rejected_here(self) -> None:
        """IP policy belongs to the egress gateway (M4), where it applies to
        every redirect. A check here is one an attacker skips with one 302 —
        and refusing at intake would also stop the platform from *recording*
        that somebody was sent at the intranet.
        """
        assert canonicalise("http://192.168.1.1/admin").canonical == "http://192.168.1.1/admin"
        assert canonicalise("http://169.254.169.254/latest/").is_ip_literal is True
