"""Log scrubbing and trace propagation (SR-OBS-01, SR-OBS-05)."""

from __future__ import annotations

import json

import pytest
import structlog

from ilip.core.logging import REDACTED, SecretScrubber, configure_logging, get_logger
from ilip.core.trace import bind_trace_id, clear_trace_context, new_trace_id
from tests.conftest import make_settings


def scrub(event: dict[str, object], secrets: frozenset[str] = frozenset()) -> dict[str, object]:
    return dict(SecretScrubber(secrets)(None, "info", event))


class TestKeyBasedRedaction:
    @pytest.mark.parametrize(
        "key",
        [
            "password",
            "passwd",
            "api_key",
            "apiKey",
            "access_key",
            "client_secret",
            "authorization",
            "Cookie",
            "private_key",
            "session_id",
            "postgres_dsn",
        ],
    )
    def test_sensitive_keys_are_redacted_regardless_of_value(self, key: str) -> None:
        assert scrub({key: "anything at all"})[key] == REDACTED

    def test_nested_sensitive_keys_are_redacted(self) -> None:
        result = scrub({"outer": {"inner": {"api_key": "leak-me"}}})
        assert result["outer"]["inner"]["api_key"] == REDACTED  # type: ignore[index]

    def test_ordinary_keys_survive(self) -> None:
        assert scrub({"status": 200, "path": "/readyz"})["path"] == "/readyz"


class TestValueBasedRedaction:
    """The case key-based redaction cannot catch: a secret inside a message."""

    def test_secret_interpolated_into_a_message_is_redacted(self) -> None:
        secret = "vt-key-material-1234"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        result = scrub({"event": f"calling provider with {secret}"}, frozenset({secret}))
        assert secret not in str(result["event"])
        assert REDACTED in str(result["event"])

    def test_secret_inside_exception_text_is_redacted(self) -> None:
        """asyncpg embeds the DSN — password and all — in connection errors."""
        password = "tR0ub4dor-and-3"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        error = ConnectionError(
            f"could not connect to postgresql://ilip:{password}@postgres:5432/ilip"  # gitleaks:allow
        )
        result = scrub({"error": error}, frozenset({password}))
        assert password not in str(result["error"])

    def test_longest_secret_is_redacted_first(self) -> None:
        """Overlapping secrets must not fragment each other's redaction."""
        longer = "abcdef123456789"  # pragma: allowlist secret / gitleaks:allow (fixture)
        shorter = "abcdef12"  # pragma: allowlist secret / gitleaks:allow (fixture)
        result = scrub({"event": f"token={longer}"}, frozenset({longer, shorter}))
        assert "abcdef" not in str(result["event"])

    def test_urls_are_not_redacted(self) -> None:
        """Analysed URLs are the subject matter and must remain in the log."""
        url = "https://phish.example/login?next=/account"
        result = scrub({"url": url})
        assert result["url"] == url


class TestScrubberRobustness:
    """Log payloads carry attacker-influenced data from M6 on; scrubbing must
    not become the denial of service."""

    def test_deep_nesting_is_truncated_not_recursed(self) -> None:
        payload: dict[str, object] = {"level": "bottom"}
        for _ in range(50):
            payload = {"nested": payload}
        result = scrub(payload)
        assert "TRUNCATED" in json.dumps(result)

    def test_wide_mappings_are_truncated(self) -> None:
        result = scrub({f"key_{i}": i for i in range(500)})
        assert "[TRUNCATED]" in result

    def test_lists_and_sets_are_scrubbed(self) -> None:
        secret = "vt-key-material-1234"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        result = scrub({"items": [{"api_key": secret}, f"raw {secret}"]}, frozenset({secret}))
        rendered = json.dumps(result)
        assert secret not in rendered


class TestPipelineIntegration:
    def test_configured_pipeline_emits_json_with_trace_id(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        configure_logging(make_settings(environment="production", log_format="json"))
        trace_id = new_trace_id()
        bind_trace_id(trace_id)
        try:
            get_logger("test").info("unit_event", path="/readyz")
        finally:
            clear_trace_context()

        line = capsys.readouterr().out.strip().splitlines()[-1]
        payload = json.loads(line)
        assert payload["trace_id"] == trace_id
        assert payload["event"] == "unit_event"
        assert payload["service"] == "ilip-api"
        assert payload["env"] == "production"
        assert "timestamp" in payload

    def test_configured_pipeline_redacts_registered_secrets(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        secret = "sk-live-not-a-real-key-0001"  # pragma: allowlist secret / gitleaks:allow (deliberate test fixture)
        configure_logging(
            make_settings(environment="production", log_format="json", llm_api_key=secret)
        )
        get_logger("test").info("outbound_call", detail=f"authorization: Bearer {secret}")

        output = capsys.readouterr().out
        assert secret not in output
        assert REDACTED in output

    def teardown_method(self) -> None:
        structlog.reset_defaults()
        clear_trace_context()
