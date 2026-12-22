"""Shared fixtures and helpers for the tests."""

import os
from collections.abc import Callable

import pytest

from fastgate import ProviderConfig

ISSUER = "https://idp.example.com"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove the fastgate variables of the machine that runs the tests."""
    for name in list(os.environ):
        if name.startswith("FASTGATE_"):
            monkeypatch.delenv(name)


@pytest.fixture
def make_config() -> Callable[..., ProviderConfig]:
    """Return a function that makes a valid configuration, with optional overrides."""

    def _make_config(**overrides: object) -> ProviderConfig:
        values: dict[str, object] = {
            "issuer": ISSUER,
            "client_id": "my-client",
            "client_secret": "my-secret",
            "redirect_uri": "https://app.example.com/auth/callback",
        }
        values.update(overrides)
        return ProviderConfig(**values)  # type: ignore[arg-type]

    return _make_config
