"""The job descriptor and the result contract — SR-DET-02, SR-SUP-03…08.

This module is the *entire* channel between the detonation zone and the control
plane. SPEC.md §3.2 removes the network path deliberately, which leaves the
content of two files: a job descriptor written inward by the supervisor, and a
result read outward by it. Everything the attacker can say to the control plane,
they say here — so this is the one parser worth writing as if it were the only
control, because for this direction it is.

**Identity is not in the result vocabulary at all.**

SR-SUP-08 requires the supervisor to bind results to the job it launched and
*ignore* identity fields in the result. Ignoring is the weaker of the two
readings, and this module takes the stronger one: :data:`RESULT_FIELDS` has no
``submission_id``, no ``trace_id``, no ``tenant_id``, so a result carrying one is
refused as an unknown field rather than accepted-and-dropped. The difference
matters when somebody later adds a field for a log line — an "ignored" field is
already in the parser's vocabulary and one careless read away from being used,
whereas a field the schema has never heard of cannot be plumbed anywhere without
a deliberate change to this file and the test that pins it.

The binding is therefore by construction: :class:`ValidatedResult` carries no id
of its own, and the supervisor attaches the ids of the job it launched. A result
*cannot* claim to be another submission's because the shape gives it nowhere to
put the claim.

**Why hand-written validation rather than a Pydantic model.**

Pydantic is used everywhere else in this codebase and is the right default. It
is the wrong choice here for one reason: its job is to be accommodating — it
coerces ``"5"`` to ``5``, accepts a list where a tuple was declared, and its
error paths are built for helpful messages rather than for a caller that must
never construct a Python object from hostile input. Here the requirement runs
the other way. Unknown fields are a *refusal*, type mismatches are a refusal, a
string one byte over its cap is a refusal, and every refusal must carry a
machine-readable reason because SR-SUP-11 turns it into a security alert rather
than a log line. Explicit checks in this file, with the reason attached at the
point of the decision, are shorter than the Pydantic configuration that would be
needed to make Pydantic behave this way — and they read as what they are.

**JSON only** (SR-SUP-09). No pickle, no YAML, no ``eval``, no dynamic import.
:func:`load_result_bytes` is the only entry point that turns bytes into objects
and it calls :func:`json.loads` and nothing else. ``tests/security`` greps the
supervisor and detonation packages for the alternatives.
"""

from __future__ import annotations

import enum
import json
import re
from dataclasses import dataclass, field
from typing import Any, Final

from ilip.detonation.caps import CapsProfile

__all__ = [
    "ARTIFACT_KINDS",
    "ARTIFACT_NAME_PATTERN",
    "JOB_FIELDS",
    "JOB_SCHEMA_VERSION",
    "MAX_RESULT_JSON_BYTES",
    "RESULT_FIELDS",
    "RESULT_SCHEMA_VERSION",
    "ArtifactClaim",
    "JobDescriptor",
    "ResultRejected",
    "ResultRejection",
    "ValidatedResult",
    "encode_job_descriptor",
    "load_result_bytes",
    "parse_job_descriptor",
    "validate_result",
]

JOB_SCHEMA_VERSION: Final[int] = 1
RESULT_SCHEMA_VERSION: Final[int] = 1

#: SR-DET-02, exhaustively. Asserted by test, not merely documented: the
#: realistic way identity reaches the sandbox is not a decision to send it, it
#: is somebody adding a field to a descriptor for a log line.
JOB_FIELDS: Final[frozenset[str]] = frozenset(
    {"schema_version", "submission_id", "url", "caps", "trace_id", "egress_token"}
)

#: Every key a result may carry. Note the absence of every identity field.
RESULT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "status",
        "final_url",
        "redirect_chain",
        "page_title",
        "console_lines",
        "artifacts",
        "error",
        "isolation_self_report",
    }
)

#: SR-SUP-04. Deliberately narrower than "a valid filename": no slashes, no
#: spaces, no dots-only names, nothing that needs quoting, nothing outside
#: ASCII. A name that matches this cannot traverse, cannot be absolute, and
#: cannot carry a NUL — the regex is anchored and NUL is not in the class.
ARTIFACT_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

#: What an artifact may claim to be. The supervisor uses this to choose a
#: content type; it never takes a content type from the result.
ARTIFACT_KINDS: Final[frozenset[str]] = frozenset(
    {"screenshot", "dom", "download", "network_log"}
)

#: The result JSON itself, before any artifact is considered. Sized to hold the
#: console and redirect allowances of the widest profile with room over, and
#: small enough that parsing it can never be the thing that exhausts memory.
MAX_RESULT_JSON_BYTES: Final[int] = 4 * 1024 * 1024

_MAX_URL_CHARS: Final[int] = 2048
_MAX_TITLE_CHARS: Final[int] = 512
_MAX_CONSOLE_LINE_CHARS: Final[int] = 2048
_MAX_ERROR_CHARS: Final[int] = 1024
_MAX_SHA256_CHARS: Final[int] = 64
_MAX_ISOLATION_REPORT_CHARS: Final[int] = 256
_SHA256_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_STATUSES: Final[frozenset[str]] = frozenset({"complete", "failed"})


class ResultRejection(enum.StrEnum):
    """Why a result was refused.

    Carried on :class:`ResultRejected` and recorded on the security alert
    (SR-SUP-11). Every value names the *shape* that was wrong rather than the
    field that carried it: an alert saying ``path_traversal`` is actionable,
    one saying "validation failed at artifacts[3].name" is a stack trace with
    better manners.
    """

    not_json = "not_json"
    not_an_object = "not_an_object"
    too_large = "too_large"
    unknown_field = "unknown_field"
    missing_field = "missing_field"
    wrong_type = "wrong_type"
    schema_version_mismatch = "schema_version_mismatch"
    string_too_long = "string_too_long"
    value_out_of_range = "value_out_of_range"
    too_many_items = "too_many_items"
    bad_artifact_name = "bad_artifact_name"
    duplicate_artifact_name = "duplicate_artifact_name"
    bad_artifact_kind = "bad_artifact_kind"
    bad_digest = "bad_digest"
    unknown_status = "unknown_status"
    nesting_too_deep = "nesting_too_deep"
    embedded_nul = "embedded_nul"


class ResultRejected(Exception):
    """A result was not accepted. Always a security event, never a parse error.

    SR-SUP-11: the supervisor raises an alert on this rather than logging a
    routine failure. The distinction is not cosmetic — a malformed result is
    either a bug in the sandbox agent or an attempt to reach the control plane
    through the one channel that exists, and the second cannot be told from the
    first at the point of rejection.
    """

    def __init__(self, rejection: ResultRejection, detail: str = "") -> None:
        self.rejection = rejection
        self.detail = detail
        super().__init__(f"{rejection.value}: {detail}" if detail else rejection.value)


# --------------------------------------------------------------------------------------
# The job descriptor: control plane -> sandbox
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class JobDescriptor:
    """Exactly the five things a detonation needs, plus the schema version.

    SR-DET-02 lists the five. ``egress_token`` is the only credential-shaped
    value in the zone and is deliberately not a credential *to* anything: it
    buys the right to make a request through the gateway for the lifetime of
    this job and nothing else (see :mod:`ilip.egress.tokens`).
    """

    submission_id: str
    url: str
    trace_id: str
    caps: str
    egress_token: str | None = None
    schema_version: int = JOB_SCHEMA_VERSION

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "submission_id": self.submission_id,
            "url": self.url,
            "caps": self.caps,
            "trace_id": self.trace_id,
            "egress_token": self.egress_token,
        }


def encode_job_descriptor(descriptor: JobDescriptor) -> bytes:
    """Serialise for the job file, refusing any field outside SR-DET-02's five.

    The check is here as well as in the test because the test catches the
    mistake in CI and this catches it if the mistake arrives by a path the test
    does not cover.
    """
    payload = descriptor.as_dict()
    unexpected = set(payload) - JOB_FIELDS
    if unexpected:
        raise ValueError(f"job descriptor carries unexpected fields: {sorted(unexpected)}")
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def parse_job_descriptor(raw: bytes) -> JobDescriptor:
    """Read a job file inside the sandbox.

    Strict in the same way as the result parser, for a different reason: the
    sandbox has no way to ask for a re-send, and a descriptor it half-understands
    is a detonation that runs under caps nobody chose.
    """
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ResultRejected(ResultRejection.not_json, str(exc)) from None
    if not isinstance(payload, dict):
        raise ResultRejected(ResultRejection.not_an_object)
    unexpected = set(payload) - JOB_FIELDS
    if unexpected:
        raise ResultRejected(ResultRejection.unknown_field, ", ".join(sorted(unexpected)))
    if payload.get("schema_version") != JOB_SCHEMA_VERSION:
        raise ResultRejected(ResultRejection.schema_version_mismatch)
    for required in ("submission_id", "url", "trace_id", "caps"):
        value = payload.get(required)
        if not isinstance(value, str) or not value:
            raise ResultRejected(ResultRejection.missing_field, required)
    token = payload.get("egress_token")
    if token is not None and not isinstance(token, str):
        raise ResultRejected(ResultRejection.wrong_type, "egress_token")
    return JobDescriptor(
        submission_id=payload["submission_id"],
        url=payload["url"],
        trace_id=payload["trace_id"],
        caps=payload["caps"],
        egress_token=token,
    )


# --------------------------------------------------------------------------------------
# The result: sandbox -> control plane
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ArtifactClaim:
    """A file the sandbox says it wrote.

    A *claim*, not a fact: the name has been validated as a name, but nothing
    here asserts the file exists, is inside the job root, is that many bytes, or
    hashes to that digest. :mod:`ilip.supervisor.collector` establishes those
    against the filesystem, because a result that could be trusted about the
    filesystem would not need a collector.
    """

    name: str
    kind: str
    sha256: str
    bytes_declared: int


@dataclass(frozen=True, slots=True)
class ValidatedResult:
    """A result that passed the schema. Still not trusted about the filesystem.

    No identity fields, by construction — see the module docstring.
    """

    status: str
    final_url: str
    redirect_chain: tuple[tuple[str, int], ...] = ()
    page_title: str = ""
    console_lines: tuple[str, ...] = ()
    artifacts: tuple[ArtifactClaim, ...] = ()
    error: str | None = None
    isolation_self_report: str | None = None
    #: Rejections that were survivable — a console line over its cap is dropped
    #: rather than failing the run, because losing one line of evidence is a
    #: smaller harm than losing the detonation. Recorded so the analyst knows
    #: the evidence is partial.
    truncations: tuple[str, ...] = field(default_factory=tuple)


def load_result_bytes(raw: bytes) -> Any:
    """Bytes to JSON, with the size cap applied *before* parsing.

    Checking afterwards would mean a 2 GB result is parsed into memory in order
    to discover it is too large, which is the denial of service the cap exists
    to prevent (SR-SUP-06 requires the check before reading; this is the same
    principle one layer in).
    """
    if len(raw) > MAX_RESULT_JSON_BYTES:
        raise ResultRejected(
            ResultRejection.too_large, f"{len(raw)} bytes > {MAX_RESULT_JSON_BYTES}"
        )
    try:
        return json.loads(raw)
    except RecursionError:
        # CPython's JSON parser recurses on nested containers. A million open
        # brackets is a stack overflow, and an unhandled one takes the
        # supervisor down — which is the DoS in SPEC.md §6.4's T row.
        raise ResultRejected(ResultRejection.nesting_too_deep) from None
    except (ValueError, UnicodeDecodeError) as exc:
        raise ResultRejected(ResultRejection.not_json, str(exc)) from None


def validate_result(payload: Any, *, caps: CapsProfile) -> ValidatedResult:
    """Validate a decoded result against the strict schema — SR-SUP-03.

    Unknown fields are refused, every string is length-capped, every number is
    range-checked, and the collection sizes are bounded by the caps the *job*
    ran under rather than by a constant — a profile allowing five screenshots
    has no business producing forty.
    """
    if not isinstance(payload, dict):
        raise ResultRejected(ResultRejection.not_an_object)

    unexpected = set(payload) - RESULT_FIELDS
    if unexpected:
        raise ResultRejected(ResultRejection.unknown_field, ", ".join(sorted(unexpected)))

    if payload.get("schema_version") != RESULT_SCHEMA_VERSION:
        raise ResultRejected(ResultRejection.schema_version_mismatch)

    status = _require_str(payload, "status", max_chars=32)
    if status not in _STATUSES:
        raise ResultRejected(ResultRejection.unknown_status, status)

    final_url = _require_str(payload, "final_url", max_chars=_MAX_URL_CHARS, allow_empty=True)
    page_title = _optional_str(payload, "page_title", max_chars=_MAX_TITLE_CHARS) or ""
    error = _optional_str(payload, "error", max_chars=_MAX_ERROR_CHARS)
    isolation = _optional_str(
        payload, "isolation_self_report", max_chars=_MAX_ISOLATION_REPORT_CHARS
    )

    truncations: list[str] = []
    redirects = _validate_redirect_chain(payload.get("redirect_chain"), caps=caps)
    console = _validate_console(
        payload.get("console_lines"), caps=caps, truncations=truncations
    )
    artifacts = _validate_artifacts(payload.get("artifacts"), caps=caps)

    return ValidatedResult(
        status=status,
        final_url=final_url,
        redirect_chain=redirects,
        page_title=page_title,
        console_lines=console,
        artifacts=artifacts,
        error=error,
        isolation_self_report=isolation,
        truncations=tuple(truncations),
    )


def _validate_redirect_chain(value: Any, *, caps: CapsProfile) -> tuple[tuple[str, int], ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ResultRejected(ResultRejection.wrong_type, "redirect_chain")
    # One over the cap is the evidence that the cap was hit, so the schema
    # accepts exactly one more than the sandbox was allowed to follow.
    if len(value) > caps.max_redirects + 1:
        raise ResultRejected(ResultRejection.too_many_items, "redirect_chain")
    chain: list[tuple[str, int]] = []
    for hop in value:
        if not isinstance(hop, dict) or set(hop) - {"url", "status"}:
            raise ResultRejected(ResultRejection.wrong_type, "redirect_chain entry")
        url = hop.get("url")
        status = hop.get("status")
        if not isinstance(url, str):
            raise ResultRejected(ResultRejection.wrong_type, "redirect_chain.url")
        _reject_nul(url, "redirect_chain.url")
        if len(url) > _MAX_URL_CHARS:
            raise ResultRejected(ResultRejection.string_too_long, "redirect_chain.url")
        # `bool` is an `int` in Python, and `True` would sail through a naive
        # isinstance check and land in the evidence as status 1.
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
            raise ResultRejected(ResultRejection.value_out_of_range, "redirect_chain.status")
        chain.append((url, status))
    return tuple(chain)


def _validate_console(
    value: Any, *, caps: CapsProfile, truncations: list[str]
) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ResultRejected(ResultRejection.wrong_type, "console_lines")
    if len(value) > caps.max_console_lines:
        raise ResultRejected(ResultRejection.too_many_items, "console_lines")
    lines: list[str] = []
    for line in value:
        if not isinstance(line, str):
            raise ResultRejected(ResultRejection.wrong_type, "console_lines entry")
        _reject_nul(line, "console_lines")
        if len(line) > _MAX_CONSOLE_LINE_CHARS:
            # Survivable: keep the prefix and say so. A hostile page printing a
            # 10 MB line should not cost the whole detonation.
            lines.append(line[:_MAX_CONSOLE_LINE_CHARS])
            truncations.append("console_line")
        else:
            lines.append(line)
    return tuple(lines)


def _validate_artifacts(value: Any, *, caps: CapsProfile) -> tuple[ArtifactClaim, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ResultRejected(ResultRejection.wrong_type, "artifacts")
    ceiling = caps.max_screenshots + 8
    if len(value) > ceiling:
        raise ResultRejected(ResultRejection.too_many_items, "artifacts")
    claims: list[ArtifactClaim] = []
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, dict) or set(entry) - {"name", "kind", "sha256", "bytes"}:
            raise ResultRejected(ResultRejection.wrong_type, "artifacts entry")
        name = entry.get("name")
        if not isinstance(name, str) or not ARTIFACT_NAME_PATTERN.match(name):
            raise ResultRejected(ResultRejection.bad_artifact_name, repr(name))
        # `.` and `..` match the charset but are directory entries, not files.
        if name in {".", ".."}:
            raise ResultRejected(ResultRejection.bad_artifact_name, name)
        if name in seen:
            # Two claims for one name means one of them describes a file that is
            # not there, and the collector would hash the same bytes twice under
            # two artifact keys.
            raise ResultRejected(ResultRejection.duplicate_artifact_name, name)
        seen.add(name)
        kind = entry.get("kind")
        if not isinstance(kind, str) or kind not in ARTIFACT_KINDS:
            raise ResultRejected(ResultRejection.bad_artifact_kind, repr(kind))
        digest = entry.get("sha256")
        if (
            not isinstance(digest, str)
            or len(digest) != _MAX_SHA256_CHARS
            or not _SHA256_PATTERN.match(digest)
        ):
            raise ResultRejected(ResultRejection.bad_digest, repr(digest))
        declared = entry.get("bytes")
        if (
            not isinstance(declared, int)
            or isinstance(declared, bool)
            or not 0 <= declared <= caps.max_response_bytes
        ):
            raise ResultRejected(ResultRejection.value_out_of_range, "artifacts.bytes")
        claims.append(
            ArtifactClaim(name=name, kind=kind, sha256=digest, bytes_declared=declared)
        )
    return tuple(claims)


def _require_str(
    payload: dict[str, Any], key: str, *, max_chars: int, allow_empty: bool = False
) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise ResultRejected(ResultRejection.wrong_type, key)
    if not value and not allow_empty:
        raise ResultRejected(ResultRejection.missing_field, key)
    _reject_nul(value, key)
    if len(value) > max_chars:
        raise ResultRejected(ResultRejection.string_too_long, key)
    return value


def _optional_str(payload: dict[str, Any], key: str, *, max_chars: int) -> str | None:
    value = payload.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ResultRejected(ResultRejection.wrong_type, key)
    _reject_nul(value, key)
    if len(value) > max_chars:
        raise ResultRejected(ResultRejection.string_too_long, key)
    return value


def _reject_nul(value: str, key: str) -> None:
    """A NUL in a string is refused everywhere, not only in file names.

    JSON permits ``\\u0000`` and Python strings carry it happily; the C string
    at the far end of a syscall does not. Anything that reaches ``open`` or a
    database driver truncates there, so a value whose Python length and whose
    effective length differ is a value that means two things — which is the
    whole mechanism behind a NUL-byte bypass.
    """
    if "\x00" in value:
        raise ResultRejected(ResultRejection.embedded_nul, key)
