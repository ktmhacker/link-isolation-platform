"""Run the egress gateway: ``python -m ilip.egress``.

A separate process from the API by requirement rather than by preference. The
gateway sits on the detonation network; the API sits on the control network; and
SPEC.md §3.2 makes the absence of a path between those two the platform's central
structural claim. One process on both networks would be that path.
"""

from __future__ import annotations

import asyncio
import contextlib

from ilip.core.config import Settings, get_settings
from ilip.core.logging import configure_logging, get_logger
from ilip.egress.budgets import TransferLimits
from ilip.egress.fingerprint import DEFAULT_PROFILE, FingerprintProfile
from ilip.egress.policy import EgressPolicy, parse_networks, parse_ports
from ilip.egress.proxy import EgressGateway, GatewayConfig

_log = get_logger("ilip.egress")


def build_gateway(settings: Settings) -> EgressGateway:
    """Assemble the gateway from settings. The one place the two meet."""
    policy = EgressPolicy(
        allow_networks=parse_networks(settings.egress_allow_networks),
        allowed_ports=parse_ports(settings.egress_allowed_ports),
    )
    limits = TransferLimits(
        connection_bytes=settings.egress_connection_byte_cap,
        job_bytes=settings.egress_job_byte_budget,
        connect_timeout=settings.egress_connect_timeout_seconds,
        idle_timeout=settings.egress_idle_timeout_seconds,
        total_timeout=settings.egress_total_timeout_seconds,
        decompression_ratio=settings.egress_decompression_ratio,
        decompressed_bytes=settings.egress_decompressed_byte_cap,
    )
    profile = build_profile(settings)
    secret = settings.egress_token_secret
    config = GatewayConfig(
        policy=policy,
        limits=limits,
        profile=profile,
        token_secret=secret.get_secret_value() if secret is not None else None,
        client_networks=parse_networks(settings.egress_client_networks),
        max_redirects=settings.egress_max_redirects,
    )
    return EgressGateway(config)


def build_profile(settings: Settings) -> FingerprintProfile:
    """The shipped profile, with any setting that was actually supplied applied
    over it. An unset override keeps the default rather than blanking the field
    — a deployment that sets only the timezone must not thereby ship an empty
    ``User-Agent``, which is the most conspicuous fingerprint of all."""
    default = DEFAULT_PROFILE
    return FingerprintProfile(
        user_agent=settings.egress_user_agent or default.user_agent,
        accept_language=settings.egress_accept_language or default.accept_language,
        accept=settings.egress_accept or default.accept,
        accept_encoding=settings.egress_accept_encoding or default.accept_encoding,
        timezone=settings.egress_timezone or default.timezone,
        viewport_width=settings.egress_viewport_width or default.viewport_width,
        viewport_height=settings.egress_viewport_height or default.viewport_height,
        platform=settings.egress_platform or default.platform,
    )


async def _run(settings: Settings) -> None:
    gateway = build_gateway(settings)
    server = await gateway.serve(settings.egress_listen_host, settings.egress_listen_port)
    async with server:
        await server.serve_forever()


def main() -> None:
    settings = get_settings()
    configure_logging(settings)
    _log.info(
        "egress_gateway_starting",
        environment=settings.environment.value,
        listen_host=settings.egress_listen_host,
        listen_port=settings.egress_listen_port,
    )
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run(settings))
    _log.info("egress_gateway_stopped")


if __name__ == "__main__":  # pragma: no cover - process entry point
    main()
