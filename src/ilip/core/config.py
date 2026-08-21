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
import ipaddress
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
        name="egress.gateway",
        requires=("egress_token_secret",),
        degraded_behaviour=(
            "The egress gateway refuses every request and no detonation can "
            "reach the internet. This is the fail-closed branch of SR-EGW-11, "
            "not a reduced service: the alternative to a policed egress path is "
            "no egress path, never an unpoliced one."
        ),
        spec_ref="SR-EGW-11",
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

    # ---- Egress gateway (SR-EGW-*) -------------------------------------------------
    #: A static address on the *detonation* network in Stage 1, not 0.0.0.0. The
    #: gateway also holds an interface on the egress network, and a listener
    #: bound to every interface would be an open proxy reachable from the one
    #: side that already has internet access. Binding to the detonation address
    #: is the primary control; `egress_client_networks` is the belt to it.
    #: Loopback by default, deliberately. A gateway bound to every interface is
    #: an open proxy on whichever of its networks is routable, and a default
    #: that is wrong in the unsafe direction is the one nobody notices. The
    #: Compose file sets the detonation-side address explicitly; a deployment
    #: that forgets to gets a gateway nothing can reach, which is a loud failure
    #: rather than a silent exposure.
    egress_listen_host: str = "127.0.0.1"
    egress_listen_port: int = Field(default=8888, ge=1, le=65535)

    #: HMAC key for per-job egress tokens. Absent means **no egress at all** —
    #: the gateway boots, answers /healthz, and refuses every proxy request
    #: (SR-EGW-11). Optional like every other secret; what differs is that its
    #: absence disables a capability rather than degrading one.
    egress_token_secret: SecretStr | None = None
    egress_token_ttl_seconds: int = Field(default=900, ge=30, le=86_400)

    #: Comma-separated CIDRs whose only policy objection may be overruled. For
    #: the offline fixture sites SPEC.md §12.1 requires, which live on an RFC1918
    #: Docker bridge. Refused outright in staging and production — see
    #: `_enforce_production_safety` — and even when set it cannot reach
    #: loopback, link-local, the metadata address, or any embedded IPv4 form.
    egress_allow_networks: str = ""
    #: Comma-separated CIDRs permitted to *use* the proxy. Empty means the
    #: listener's binding is the only restriction.
    egress_client_networks: str = ""
    #: Comma-separated destination ports. See `ilip.egress.policy`.
    egress_allowed_ports: str = "80,443,8080,8443"

    #: SR-EGW-10. Bytes on the wire, per connection and across one job.
    egress_connection_byte_cap: int = Field(default=64 * 1024 * 1024, ge=64 * 1024)
    egress_job_byte_budget: int = Field(default=256 * 1024 * 1024, ge=64 * 1024)
    egress_connect_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    #: Silence from the peer before it is considered gone.
    egress_idle_timeout_seconds: float = Field(default=20.0, gt=0, le=300)
    #: Wall clock for the whole exchange. This is the slowloris control: an idle
    #: timeout alone never fires against a peer that dribbles one byte at a time.
    egress_total_timeout_seconds: float = Field(default=120.0, gt=0, le=1800)
    egress_decompression_ratio: int = Field(default=200, ge=2, le=10_000)
    egress_decompressed_byte_cap: int = Field(default=64 * 1024 * 1024, ge=64 * 1024)
    #: 3xx responses relayed for one job before the chain is called a loop.
    egress_max_redirects: int = Field(default=10, ge=0, le=50)

    #: SR-EGW-07. ``None`` means "use the profile shipped in
    #: `ilip.egress.fingerprint`", which stays the single source of truth for
    #: what ILIP looks like on the wire — repeating those strings here would give
    #: the platform two answers to the question "what is our user agent", and the
    #: one in the config file would win silently. Stable across runs by design: a
    #: fingerprint that varies per request is itself a fingerprint.
    egress_user_agent: str | None = None
    egress_accept_language: str | None = None
    egress_accept: str | None = None
    egress_accept_encoding: str | None = None
    egress_timezone: str | None = None
    egress_viewport_width: int | None = Field(default=None, ge=320, le=7680)
    egress_viewport_height: int | None = Field(default=None, ge=240, le=4320)
    egress_platform: str | None = None

    # ---- Detonation sandbox and supervisor (SR-DET-*, SR-SUP-*) --------------------
    #: The image one detonation runs. Tagged rather than digest-pinned for the
    #: same reason as every other image here — see SR-SC-02, still open.
    detonation_image: str = "ilip-detonation:local"

    #: The Docker network the sandbox is attached to, and the only one. It is
    #: `internal: true` in Compose, so a container on it has no default route:
    #: not to the internet, not to the host, not to 169.254.169.254, and not to
    #: the control plane. SPEC.md §12.1 makes this the security boundary rather
    #: than a convenience.
    detonation_network: str = "ilip_detonation"

    #: Where per-job directories are made. Two views of one place: the first is
    #: this process's path, the second is the host path the Docker daemon needs
    #: for `--mount source=`. They differ whenever the supervisor is itself
    #: containerised, which in Stage 1 is always.
    supervisor_job_root: Path = Path("/var/lib/ilip/jobs")
    supervisor_job_root_host: Path | None = None

    #: SR-DET-07. The wall clock enforced from *outside* the sandbox. Longer
    #: than the sandbox's own page timeout on purpose: the inner one is the
    #: sandbox trying to finish tidily, this one is the kill that does not
    #: depend on the sandbox agreeing.
    detonation_timeout_seconds: float = Field(default=180.0, gt=0, le=1800)

    #: SR-DET-06. Per detonation, enforced by the kernel's cgroup rather than by
    #: anything the sandbox can influence.
    detonation_memory: str = "1g"
    detonation_cpus: str = "1.0"
    detonation_pids_limit: int = Field(default=256, ge=16, le=8192)
    #: SR-DET-08. The sandbox's writable space, size-limited and noexec.
    detonation_tmpfs_size: str = "256m"

    #: SR-DET-10. `None` uses the daemon's default seccomp profile, which the
    #: requirement names as the minimum acceptable. A path here ships a
    #: tightened profile once one has been validated against Chromium.
    detonation_seccomp_profile: str | None = None

    #: SR-DET-14, and the reason it is a string rather than a boolean. A
    #: deployment that requires gVisor and gets runc must have its jobs
    #: *rejected*, not quietly downgraded, so this is compared against the class
    #: the run actually received.
    min_isolation_class: str = "standard-hardened"

    #: How the sandbox reaches the gateway. The only route out of the detonation
    #: network, and it is authenticated per job.
    detonation_egress_proxy_url: str | None = None

    #: The authoritative concurrency cap (SPEC.md §4, Q-1). Each detonation is a
    #: container holding a memory and CPU reservation, so an unbounded pool does
    #: not degrade — it exhausts the host and takes the control plane sharing it
    #: down too. Intake's `queue_max_depth` is the early refusal in front of
    #: this; this is the limit that actually binds.
    detonation_concurrency: int = Field(default=2, ge=1, le=64)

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
        if self.egress_allow_networks.strip():
            # The escape hatch exists for the offline fixture sites SPEC.md
            # §12.1 requires, which sit on an RFC1918 bridge. In a real
            # deployment there is no such fixture and the only thing the setting
            # could do is let the detonation zone reach the operator's own
            # network — which is the single outcome this milestone exists to
            # prevent.
            problems.append("ILIP_EGRESS_ALLOW_NETWORKS must be empty outside dev/test")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @model_validator(mode="after")
    def _validate_egress_lists(self) -> Settings:
        """Parse the comma-separated egress lists at boot, not at first request.

        A typo in a CIDR is a security-relevant misconfiguration, and the moment
        to find out is process start — not the first time a detonation needs the
        network, by which point the failure looks like an outage rather than a
        settings error.
        """
        for name in ("egress_allow_networks", "egress_client_networks"):
            raw: str = getattr(self, name)
            for item in (part.strip() for part in raw.split(",")):
                if not item:
                    continue
                try:
                    ipaddress.ip_network(item, strict=False)
                except ValueError as exc:
                    raise ValueError(f"ILIP_{name.upper()}: {exc}") from exc

        ports = [part.strip() for part in self.egress_allowed_ports.split(",") if part.strip()]
        if not ports:
            raise ValueError("ILIP_EGRESS_ALLOWED_PORTS must name at least one port")
        for item in ports:
            if not item.isdigit() or not 1 <= int(item) <= 65535:
                raise ValueError(f"ILIP_EGRESS_ALLOWED_PORTS: not a port: {item}")
        return self

    @model_validator(mode="after")
    def _validate_isolation_policy(self) -> Settings:
        """Refuse an unrecognised `min_isolation_class` at boot — SR-DET-14.

        A misspelt class must not be treated as "no minimum". The knob exists so
        that a high-assurance deployment fails closed, and a typo that quietly
        disables it would defeat the one requirement it is here to satisfy.
        """
        from ilip.supervisor.isolation import IsolationClass

        valid = {member.value for member in IsolationClass}
        if self.min_isolation_class not in valid:
            raise ValueError(
                f"ILIP_MIN_ISOLATION_CLASS: unknown class {self.min_isolation_class!r}; "
                f"expected one of {sorted(valid)}"
            )
        return self

    # ---- Derived views ------------------------------------------------------------

    @property
    def resolved_job_root_host(self) -> Path:
        """The job root as the Docker daemon sees it.

        Falls back to this process's own path, which is correct exactly when the
        supervisor runs on the host rather than in a container.
        """
        return self.supervisor_job_root_host or self.supervisor_job_root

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
