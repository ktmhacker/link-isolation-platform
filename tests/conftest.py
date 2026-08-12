"""Shared test fixtures.

The important one is :func:`isolated_env`. ``Settings`` reads ``.env`` by
default, and a developer's real ``.env`` sitting in the repo root would silently
supply credentials to tests that exist specifically to prove the platform works
*without* them. Every settings object in the suite is therefore built with
``_env_file=None`` and a scrubbed environment.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ilip.core.config import Settings, get_settings

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Remove every ILIP_* variable and reset the settings cache."""
    for key in list(os.environ):
        if key.startswith("ILIP_"):
            monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def make_settings(**overrides: Any) -> Settings:
    """Build Settings without touching the on-disk .env."""
    return Settings(_env_file=None, **overrides)  # type: ignore[call-arg]


@pytest.fixture
def settings() -> Settings:
    """Settings as they are on a completely fresh, secret-less deployment."""
    return make_settings()


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT
