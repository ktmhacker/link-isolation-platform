"""``make dev-env`` must produce a file the application can actually load.

``Settings`` uses ``extra="forbid"`` so that a typo in a security-relevant
variable fails loudly instead of falling back to a default. The cost of that
choice is that any ``ILIP_*`` variable the generator emits but the model does not
declare turns into a hard boot failure — and it would be discovered by a
developer at ``uvicorn`` time, not here. This file is the guard.
"""

from __future__ import annotations

import io
import re
from contextlib import redirect_stdout

import pytest

from ilip.core.config import Settings
from scripts.gen_dev_env import main as gen_dev_env

_ASSIGNMENT = re.compile(r"^(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>.*)$")


@pytest.fixture
def generated() -> dict[str, str]:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        assert gen_dev_env() == 0
    values: dict[str, str] = {}
    for line in buffer.getvalue().splitlines():
        match = _ASSIGNMENT.match(line.strip())
        if match:
            values[match.group("key")] = match.group("value")
    return values


class TestGeneratedEnvironmentIsLoadable:
    def test_every_ilip_variable_is_a_declared_setting(self, generated: dict[str, str]) -> None:
        declared = set(Settings.model_fields)
        unknown = [
            key
            for key in generated
            if key.startswith("ILIP_") and key.removeprefix("ILIP_").lower() not in declared
        ]
        assert not unknown, (
            "generated .env declares ILIP_* variables the model forbids; the app "
            f"will refuse to start: {unknown}. Compose-only knobs must not use "
            "the ILIP_ prefix."
        )

    def test_settings_construct_from_the_generated_values(
        self, generated: dict[str, str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The end-to-end version of the check above."""
        for key, value in generated.items():
            monkeypatch.setenv(key, value)
        settings = Settings(_env_file=None)  # type: ignore[call-arg]
        assert settings.environment.value == "dev"


class TestGeneratedCredentials:
    def test_infrastructure_passwords_are_random_per_run(self) -> None:
        def render() -> str:
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                gen_dev_env()
            return buffer.getvalue()

        first, second = render(), render()
        assert first != second, "dev credentials must not be a fixed constant"

    @pytest.mark.parametrize(
        "key", ["POSTGRES_PASSWORD", "REDIS_PASSWORD", "MINIO_ROOT_PASSWORD"]
    )
    def test_passwords_are_long_enough_to_be_worth_having(
        self, generated: dict[str, str], key: str
    ) -> None:
        assert len(generated[key]) >= 24, f"{key} is too short to resist offline guessing"

    def test_no_external_credential_is_generated(self, generated: dict[str, str]) -> None:
        """The generator creates *local infrastructure* credentials only. Inventing
        a placeholder API key would half-enable a connector — the exact failure
        the empty-string-is-absent rule exists to prevent."""
        for key in generated:
            assert "API_KEY" not in key
            assert "CLIENT_SECRET" not in key
