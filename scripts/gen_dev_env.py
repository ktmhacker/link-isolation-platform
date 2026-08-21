#!/usr/bin/env python3
"""Generate a .env with freshly random local development credentials.

Why this exists: SR-SC-06 forbids credentials in the repository, and a
docker-compose file with ``POSTGRES_PASSWORD=postgres`` baked in is exactly the
pattern that ends up copied into a staging deployment. Local credentials are
therefore generated per developer, per checkout, and never committed.

Every value here is for a local Compose stack only. Real deployments source
secrets from a secrets manager or a mounted secrets directory
(``ILIP_SECRETS_DIR``), never from this file.
"""

from __future__ import annotations

import secrets
import sys
from datetime import UTC, datetime


def token(length: int = 32) -> str:
    """URL-safe random token. 32 bytes ≈ 256 bits of entropy."""
    return secrets.token_urlsafe(length)


def main() -> int:
    generated = datetime.now(UTC).isoformat(timespec="seconds")
    lines = [
        "# ILIP local development environment — GENERATED, DO NOT COMMIT.",
        f"# Generated {generated} by scripts/gen_dev_env.py",
        "#",
        "# These credentials exist only for the local Compose stack. Regenerate at",
        "# any time with: rm .env && make dev-env",
        "",
        "# --- Compose-only variables (not read by the application) ---",
        "POSTGRES_USER=ilip",
        "POSTGRES_DB=ilip",
        f"POSTGRES_PASSWORD={token()}",
        # The role the API actually connects as. Separate from the owner's
        # password because that separation is the whole point: `ilip_app` holds
        # no CREATE and no DELETE, so a compromise of the application cannot
        # rewrite the audit log or drop the trigger that protects it.
        f"POSTGRES_APP_PASSWORD={token()}",
        f"REDIS_PASSWORD={token()}",
        # HMAC key for per-job egress tokens (M4). Without it the gateway
        # refuses every request and no detonation reaches the internet — the
        # fail-closed branch of SR-EGW-11, and the reason this is generated
        # rather than left optional in a local stack.
        f"EGRESS_TOKEN_SECRET={token()}",
        "MINIO_ROOT_USER=ilip-local",
        f"MINIO_ROOT_PASSWORD={token()}",
        # Host port the API is published on. Deliberately NOT prefixed ILIP_:
        # Settings uses extra='forbid', so an ILIP_* variable it does not
        # declare is a hard validation error — which is the behaviour we want
        # for a typo'd security setting, and exactly the wrong behaviour for a
        # Compose-only knob. ILIP_ means "read by the application", nothing else.
        "COMPOSE_API_PUBLISH_PORT=8000",
        # `enforce` refuses to start the gateway if the kernel-level SR-EGW-02
        # rules cannot be installed. Set to `warn` on a host whose kernel has no
        # iptables — the application-layer policy is unchanged, and it becomes a
        # decision the operator made rather than a silent downgrade.
        "EGRESS_FIREWALL_MODE=enforce",
        # M5. Where per-job directories live *on the host*. It has to be a host
        # path because the Docker daemon interprets `--mount source=` on the
        # host, and the supervisor is itself a container — see
        # ilip.supervisor.jobdir on why one directory needs two names. Not
        # ILIP_-prefixed: it is a Compose knob, and Settings uses extra='forbid'.
        "COMPOSE_JOB_ROOT_HOST=/tmp/ilip-jobs",
        "",
        "# --- Application settings (ILIP_ prefix) ---",
        "ILIP_ENVIRONMENT=dev",
        "ILIP_LOG_LEVEL=INFO",
        "ILIP_LOG_FORMAT=json",
        "",
        "# --- Optional external credentials ---",
        "# Every one of these is optional. Leave them unset: the platform boots",
        "# and runs without them, reports the affected capabilities as degraded",
        "# in the startup log, and counts them on /readyz.",
        "#",
        "# ILIP_VIRUSTOTAL_API_KEY=",
        "# ILIP_GOOGLE_SAFE_BROWSING_API_KEY=",
        "# ILIP_PHISHTANK_API_KEY=",
        "# ILIP_URLSCAN_API_KEY=",
        "# ILIP_LLM_API_KEY=",
        "# ILIP_OIDC_ISSUER=",
        "# ILIP_OIDC_CLIENT_ID=",
        "# ILIP_OIDC_CLIENT_SECRET=",
        "",
    ]
    sys.stdout.write("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
