"""Configuration behaviour — the M1 "boots with an empty secret store" property.

These are the tests that make graceful degradation a fact rather than an
intention.
"""

from __future__ import annotations

import pytest
from pydantic import SecretStr, ValidationError

from ilip.core.config import (
    OPTIONAL_FEATURES,
    Environment,
    LogFormat,
    Settings,
)
from tests.conftest import make_settings


class TestEmptySecretStore:
    """M1 done-when: the app must construct its configuration with no secrets."""

    def test_settings_construct_with_no_environment_at_all(self) -> None:
        settings = make_settings()
        assert settings.environment is Environment.dev
        assert settings.service_name == "ilip-api"

    def test_every_secret_defaults_to_none(self) -> None:
        settings = make_settings()
        secret_fields = [
            name
            for name, field in Settings.model_fields.items()
            if field.annotation in (SecretStr | None, SecretStr)
        ]
        assert secret_fields, "expected the model to declare SecretStr fields"
        for name in secret_fields:
            assert getattr(settings, name) is None, f"{name} must default to None"

    def test_every_optional_feature_reports_degraded(self) -> None:
        settings = make_settings()
        degraded = settings.degraded_capabilities()
        assert len(degraded) == len(OPTIONAL_FEATURES)
        for capability in degraded:
            assert capability.missing, "a degraded capability must say what is missing"
            assert capability.degraded_behaviour, "degradation must state the fallback"
            assert capability.spec_ref, "degradation must cite the requirement"

    def test_no_capability_is_silently_dropped(self) -> None:
        """Every declared feature appears in the report, enabled or not."""
        settings = make_settings()
        reported = {c.name for c in settings.capabilities()}
        assert reported == {f.name for f in OPTIONAL_FEATURES}


class TestCapabilityDetection:
    def test_capability_enables_when_its_credential_is_present(self) -> None:
        settings = make_settings(virustotal_api_key="vt-key-material-1234")  # gitleaks:allow
        by_name = {c.name: c for c in settings.capabilities()}
        assert by_name["intel.virustotal"].enabled is True
        assert by_name["intel.virustotal"].missing == ()

    def test_multi_credential_capability_needs_all_parts(self) -> None:
        settings = make_settings(oidc_issuer="https://idp.example", oidc_client_id="abc")
        by_name = {c.name: c for c in settings.capabilities()}
        capability = by_name["identity.oidc"]
        assert capability.enabled is False
        assert capability.missing == ("oidc_client_secret",)

    def test_empty_string_counts_as_absent(self) -> None:
        """A secrets manager with no value for a key injects "" — that must degrade.

        Treating "" as configured would half-enable a connector and produce
        authentication failures at analysis time instead of an honest
        "unavailable: no_credential" on the verdict.
        """
        settings = make_settings(virustotal_api_key="   ", urlscan_api_key="")
        by_name = {c.name: c for c in settings.capabilities()}
        assert by_name["intel.virustotal"].enabled is False
        assert by_name["intel.urlscan"].enabled is False


class TestConfigurationSafety:
    def test_unknown_ilip_variable_is_rejected(self) -> None:
        """A typo in a security setting must fail loudly, not fall back to default."""
        with pytest.raises(ValidationError):
            make_settings(ilip_sandbox_hardening="off")

    @pytest.mark.parametrize("environment", ["staging", "production"])
    def test_debug_is_refused_in_production_like_environments(self, environment: str) -> None:
        with pytest.raises(ValidationError, match="ILIP_DEBUG"):
            make_settings(environment=environment, debug=True)

    @pytest.mark.parametrize("environment", ["staging", "production"])
    def test_console_logging_is_refused_in_production_like_environments(
        self, environment: str
    ) -> None:
        with pytest.raises(ValidationError, match="ILIP_LOG_FORMAT"):
            make_settings(environment=environment, log_format="console")

    def test_absent_credentials_are_never_a_production_error(self) -> None:
        """Production with an empty secret store must still construct.

        This is the counterpart to the checks above: we refuse *insecure*
        settings, never *absent* ones.
        """
        settings = make_settings(environment="production")
        assert settings.environment is Environment.production
        assert len(settings.degraded_capabilities()) == len(OPTIONAL_FEATURES)

    def test_log_format_defaults_to_json_outside_dev(self) -> None:
        assert make_settings().resolved_log_format is LogFormat.console
        assert make_settings(environment="production").resolved_log_format is LogFormat.json

    def test_inbound_trace_header_is_not_trusted_by_default(self) -> None:
        """Caller-supplied trace IDs are attacker-influenced on the intake path."""
        assert make_settings().trust_inbound_trace_header is False


class TestSecretHandling:
    def test_repr_does_not_leak_secret_material(self) -> None:
        settings = make_settings(virustotal_api_key="super-secret-value-9999")  # gitleaks:allow
        assert "super-secret-value-9999" not in repr(settings)
        assert "super-secret-value-9999" not in str(settings)

    def test_json_dump_masks_secrets(self) -> None:
        settings = make_settings(llm_api_key="sk-not-a-real-key-000000")  # gitleaks:allow
        dumped = settings.model_dump_json()
        assert "sk-not-a-real-key-000000" not in dumped

    def test_secret_values_collects_configured_secrets(self) -> None:
        settings = make_settings(virustotal_api_key="vt-key-material-1234")  # gitleaks:allow
        assert "vt-key-material-1234" in settings.secret_values()

    def test_secret_values_extracts_password_embedded_in_a_dsn(self) -> None:
        """asyncpg puts the whole DSN in connection errors; the password inside
        it has to be redactable on its own."""
        settings = make_settings(
            postgres_dsn="postgresql://ilip:tR0ub4dor-and-3@postgres:5432/ilip"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        )
        values = settings.secret_values()
        assert "tR0ub4dor-and-3" in values

    def test_short_values_are_not_registered_for_redaction(self) -> None:
        """Redacting a 3-character secret would blank unrelated log content."""
        settings = make_settings(virustotal_api_key="abc")
        assert "abc" not in settings.secret_values()
