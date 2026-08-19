"""Configuration for ILIP.

Two rules govern this module, both from SPEC.md §2.5 and §9:

1. **Every secret is optional.** The platform MUST boot and serve health checks
   with a completely empty secret store. Nothing here may raise because a
   credential is absent.
2. **Degradation is explicit, never silent.** Anything unavailable because a
   credential is missing is reported through :meth:`Settings.capabilities`,
   logged at startup, and (from M7) stamped onto the verdict as a degraded
   source.

Secrets are typed ``SecretStr`` so that ``repr()``, ``str()`` and
``model_dump(mode="json")`` mask them by default (SR-OBS-05). The concrete
values are exposed in exactly one place — :meth:`Settings.secret_values` — which
feeds the log scrubber so an accidentally interpolated secret is redacted rather
than logged.
"""

from __future__ import annotations

import datetime as dt
import enum
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

__all__ = [
    "OPTIONAL_FEATURES",
    "CapabilityStatus",
    "Environment",
    "LogFormat",
    "OptionalFeature",
    "Settings",
    "get_settings",
]

#: Values shorter than this are not used for value-based log redaction; short
#: strings ("dev", "1234") would redact unrelated log content.
MIN_REDACTABLE_SECRET_LENGTH = 8


class Environment(enum.StrEnum):
    """Deployment environment. Controls security defaults, never features."""

    dev = "dev"
    test = "test"
    staging = "staging"
    production = "production"

    @property
    def is_production_like(self) -> bool:
        return self in (Environment.staging, Environment.production)


class LogFormat(enum.StrEnum):
    json = "json"
    console = "console"


@dataclass(frozen=True, slots=True)
class OptionalFeature:
    """A capability that exists only when its credentials are configured.

    ``degraded_behaviour`` is the honest, user-facing sentence describing what
    the platform does *instead*. It is surfaced in the startup report and,
    later, on the verdict.
    """

    name: str
    requires: tuple[str, ...]
    degraded_behaviour: str
    spec_ref: str


@dataclass(frozen=True, slots=True)
class CapabilityStatus:
    name: str
    enabled: bool
    missing: tuple[str, ...]
    degraded_behaviour: str
    spec_ref: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "missing": list(self.missing),
            "degraded_behaviour": self.degraded_behaviour,
            "spec_ref": self.spec_ref,
        }


#: The registry of optional, credential-gated capabilities.
#:
#: Milestone discipline: an entry here describes *configuration*, not an
#: implementation. The connectors themselves arrive in M7 (intel), M9 (LLM) and
#: M2 (OIDC). Declaring them now is what lets M1 prove the "boots with an empty
#: secret store, and says what it lost" property end to end.
OPTIONAL_FEATURES: tuple[OptionalFeature, ...] = (
    OptionalFeature(
        name="intel.virustotal",
        requires=("virustotal_api_key",),
        degraded_behaviour=(
            "VirusTotal reputation signal omitted; verdict weights are "
            "renormalised over the remaining sources and a confidence ceiling "
            "is applied."
        ),
        spec_ref="SR-TI-01, SR-VE-05",
    ),
    OptionalFeature(
        name="intel.google_safe_browsing",
        requires=("google_safe_browsing_api_key",),
        degraded_behaviour=(
            "Google Safe Browsing reputation signal omitted; verdict weights "
            "renormalised and confidence ceiling applied."
        ),
        spec_ref="SR-TI-01, SR-VE-05",
    ),
    OptionalFeature(
        name="intel.phishtank",
        requires=("phishtank_api_key",),
        degraded_behaviour="PhishTank corroboration omitted from the reputation family.",
        spec_ref="SR-TI-01",
    ),
    OptionalFeature(
        name="intel.urlscan",
        requires=("urlscan_api_key",),
        degraded_behaviour="urlscan.io corroboration omitted from the reputation family.",
        spec_ref="SR-TI-01",
    ),
    OptionalFeature(
        name="llm.explanation",
        requires=("llm_api_key",),
        degraded_behaviour=(
            "Narrative explanations disabled. The deterministic evidence list is "
            "unaffected — the LLM never influences label or confidence."
        ),
        spec_ref="SR-LLM-01",
    ),
    OptionalFeature(
        name="identity.oidc",
        requires=("oidc_issuer", "oidc_client_id", "oidc_client_secret"),
        degraded_behaviour=(
            "Enterprise SSO disabled; only single-analyst local authentication "
            "is available. Not an enterprise posture."
        ),
        spec_ref="SR-ID-01",
    ),
)


class Settings(BaseSettings):
    """Runtime configuration.

    Every field either has a safe default or is ``None``. Constructing this with
    an empty environment MUST succeed — that property is asserted by
    ``tests/unit/test_config.py::TestEmptySecretStore``.
    """

    model_config = SettingsConfigDict(
        env_prefix="ILIP_",
        env_file=".env",
        env_file_encoding="utf-8",
        # Unknown ILIP_* variables are an error: a typo in a security-relevant
        # setting must not silently fall back to the default.
        extra="forbid",
        case_sensitive=False,
        validate_default=True,
    )

    # ---- Identity of this process -------------------------------------------------
    environment: Environment = Environment.dev
    service_name: str = "ilip-api"

    # ---- Logging ------------------------------------------------------------------
    log_level: str = "INFO"
    #: ``None`` resolves to console in dev, JSON everywhere else.
    log_format: LogFormat | None = None
    debug: bool = False

    # ---- HTTP ---------------------------------------------------------------------
    http_host: str = "127.0.0.1"
    http_port: int = Field(default=8000, ge=1, le=65535)

    #: Header used to propagate the trace ID (SR-OBS-01).
    trace_header: str = "X-Trace-Id"
    #: Whether to adopt a caller-supplied trace ID as *this deployment's*
    #: correlation id.
    #:
    #: Stays False. On the intake path the caller is an endpoint agent relaying
    #: an attacker-influenced click, so an inbound header is
    #: attacker-controllable: adopting it lets a submitter choose which existing
    #: investigation their traffic appears inside, or collide every request onto
    #: one id and make the log unsearchable.
    #:
    #: M3 was planned to enable this for authenticated callers. It records the
    #: claim instead — `submission.client_trace_id` — the same treatment the
    #: endpoint's claimed clock gets in `ilip.audit.events`. The client can
    #: correlate its own logs with ours; it cannot choose our correlation id.
    trust_inbound_trace_header: bool = False

    # ---- Infrastructure (optional: absence means "not ready", never "crash") -------
    postgres_dsn: SecretStr | None = None
    redis_url: SecretStr | None = None
    objectstore_endpoint: str | None = None
    objectstore_access_key: SecretStr | None = None
    objectstore_secret_key: SecretStr | None = None

    #: Per-dependency readiness probe budget. Readiness must never hang.
    readiness_timeout_seconds: float = Field(default=2.0, gt=0, le=30)

    # ---- Optional external credentials (see OPTIONAL_FEATURES) --------------------
    virustotal_api_key: SecretStr | None = None
    google_safe_browsing_api_key: SecretStr | None = None
    phishtank_api_key: SecretStr | None = None
    urlscan_api_key: SecretStr | None = None

    llm_api_key: SecretStr | None = None
    llm_model: str | None = None

    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: SecretStr | None = None

    # ---- Tenancy (D-01: single-tenant per deployment) -----------------------------
    #: Present throughout for future use. One deployment serves one tenant, so
    #: this is configuration rather than a value read off a request — a
    #: request-supplied tenant is a request-supplied authorisation scope.
    tenant_id: str = "default"

    # ---- Database ------------------------------------------------------------------
    #: Small and bounded. The API is stateless and scales out; a large
    #: per-replica pool multiplies into a connection count Postgres refuses,
    #: and that failure arrives as intermittent 500s under exactly the load
    #: the extra connections were meant to serve.
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_pool_max_overflow: int = Field(default=5, ge=0, le=50)

    #: Redis carries the rate-limit counters and the job queue, both on the
    #: request path. A slow Redis must become a fast 503, not a hung request.
    redis_timeout_seconds: float = Field(default=2.0, gt=0, le=30)

    # ---- Intake limits (SR-API-06, SR-API-07, SR-API-08) ---------------------------
    #: SR-API-08. A submission is a URL and a little context; 64 KiB is roughly
    #: thirty times the largest legitimate body and still small enough that a
    #: flood of maximum-size requests cannot exhaust memory.
    max_request_body_bytes: int = Field(default=64 * 1024, ge=1024, le=8 * 1024 * 1024)
    #: SR-API-08. See `ilip.intake.urls.DEFAULT_MAX_URL_LENGTH`.
    max_url_length: int = Field(default=2048, ge=64, le=8192)

    #: SR-API-06. Three scopes because they are three different abuses — see
    #: `ilip.intake.limits`. The per-user default allows a burst of genuine
    #: clicking without allowing an automated flood.
    rate_limit_user_per_minute: int = Field(default=30, ge=1, le=100_000)
    rate_limit_device_per_minute: int = Field(default=60, ge=1, le=100_000)
    rate_limit_tenant_per_minute: int = Field(default=600, ge=1, le=1_000_000)

    #: SR-API-06, last clause. A statement about the sandbox fleet, not about
    #: any submitter: it is the number of browsers that may be running at once.
    detonation_concurrency_cap: int = Field(default=8, ge=1, le=1000)

    #: SR-API-07. Beyond this backlog, intake returns 429 with `Retry-After`
    #: rather than accepting work the fleet has no prospect of draining.
    queue_max_depth: int = Field(default=500, ge=1, le=1_000_000)

    #: Redis Streams names. The supervisor (M5) reads the same two.
    queue_stream: str = "ilip:jobs"
    queue_consumer_group: str = "ilip-supervisors"

    #: How long a detonated URL answers later submissions of the same URL.
    #: Fifteen minutes is short enough that a page which turns hostile after
    #: being served benign content is re-examined quickly, and long enough to
    #: absorb a department all clicking one phishing mail at once.
    dedup_window_seconds: int = Field(default=900, ge=0, le=86_400)

    #: SR-API-09. Long enough to cover a client retrying across a restart,
    #: short enough that the key table is not a permanent record of every
    #: request ever made.
    idempotency_ttl_seconds: int = Field(default=86_400, ge=60, le=2_592_000)

    # ---- Audit --------------------------------------------------------------------
    #: SR-AUD-04. The documented default is 365 days (SPEC.md §10). The floor is
    #: 1 day rather than 0 because a zero-day retention is a disabled audit log
    #: written as a number, and it should not be reachable by a typo in an
    #: environment variable.
    audit_retention_days: int = Field(default=365, ge=1, le=3650)

    @property
    def audit_retention(self) -> dt.timedelta:
        """The configured audit retention window (SR-AUD-04)."""
        return dt.timedelta(days=self.audit_retention_days)

    # ---- Validation ---------------------------------------------------------------

    @model_validator(mode="after")
    def _enforce_production_safety(self) -> Settings:
        """Reject configurations that are unsafe in production-like environments.

        This is deliberately narrow. It refuses *insecure* settings; it never
        refuses *absent* credentials, because refusing those would break the
        "boots with an empty secret store" requirement.
        """
        if not self.environment.is_production_like:
            return self

        problems: list[str] = []
        if self.debug:
            problems.append("ILIP_DEBUG must be false outside dev/test")
        if self.log_format is LogFormat.console:
            problems.append("ILIP_LOG_FORMAT must be 'json' outside dev/test")
        if (
            self.postgres_dsn is not None
            and self.postgres_dsn.get_secret_value().strip().startswith("sqlite")
        ):
            # SQLite is the unit suite's database. It has no roles, so the
            # append-only grant that makes SR-AUD-03 real does not exist there,
            # and a deployment that reached production on it would have an audit
            # log the application itself could rewrite.
            problems.append("ILIP_POSTGRES_DSN must not be a SQLite URL outside dev/test")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    # ---- Derived views ------------------------------------------------------------

    @property
    def resolved_log_format(self) -> LogFormat:
        if self.log_format is not None:
            return self.log_format
        return LogFormat.console if self.environment is Environment.dev else LogFormat.json

    def capabilities(self) -> tuple[CapabilityStatus, ...]:
        """Report every optional capability and why it is or is not available."""
        statuses: list[CapabilityStatus] = []
        for feature in OPTIONAL_FEATURES:
            missing = tuple(
                field for field in feature.requires if _is_absent(getattr(self, field, None))
            )
            statuses.append(
                CapabilityStatus(
                    name=feature.name,
                    enabled=not missing,
                    missing=missing,
                    degraded_behaviour=feature.degraded_behaviour,
                    spec_ref=feature.spec_ref,
                )
            )
        return tuple(statuses)

    def degraded_capabilities(self) -> tuple[CapabilityStatus, ...]:
        return tuple(c for c in self.capabilities() if not c.enabled)

    def secret_values(self) -> frozenset[str]:
        """Concrete secret values, for the log scrubber only (SR-OBS-05).

        This is the single place secrets are unwrapped. Anything long enough to
        be distinctive is registered so that a stray f-string cannot leak it.
        """
        values: set[str] = set()
        for name, value in self:
            if isinstance(value, SecretStr):
                raw = value.get_secret_value()
                if len(raw) >= MIN_REDACTABLE_SECRET_LENGTH:
                    values.add(raw)
                    # DSNs embed a password; register that component too.
                    embedded = _embedded_password(raw)
                    if embedded and len(embedded) >= MIN_REDACTABLE_SECRET_LENGTH:
                        values.add(embedded)
            del name
        return frozenset(values)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return (
            f"Settings(environment={self.environment.value}, "
            f"service={self.service_name}, "
            f"degraded={len(self.degraded_capabilities())})"
        )


def _is_absent(value: object) -> bool:
    """True when a setting counts as "not configured".

    An empty string is treated as absent: injecting ``ILIP_VIRUSTOTAL_API_KEY=""``
    from a secrets manager that has no value for the key is common, and must
    degrade rather than half-enable a feature.
    """
    if value is None:
        return True
    if isinstance(value, SecretStr):
        return not value.get_secret_value().strip()
    if isinstance(value, str):
        return not value.strip()
    return False


def _embedded_password(dsn: str) -> str | None:
    """Extract the password from the userinfo component of a URL-style DSN."""
    if "://" not in dsn or "@" not in dsn:
        return None
    try:
        _, rest = dsn.split("://", 1)
        userinfo, _ = rest.rsplit("@", 1)
    except ValueError:  # pragma: no cover - defensive
        return None
    if ":" not in userinfo:
        return None
    return userinfo.split(":", 1)[1] or None


def _secrets_dir() -> Path | None:
    """Directory-backed secrets (Docker/K8s secret mounts, external-secrets).

    Files-on-disk are preferred over environment variables for real deployments:
    they are not inherited by child processes and do not appear in ``/proc/*/environ``.
    """
    raw = os.environ.get("ILIP_SECRETS_DIR")
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_dir() else None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton.

    Tests call ``get_settings.cache_clear()`` after mutating the environment.
    """
    directory = _secrets_dir()
    if directory is not None:
        return Settings(_secrets_dir=directory)  # type: ignore[call-arg]
    return Settings()
