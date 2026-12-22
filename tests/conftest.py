"""Shared fixtures and helpers for the tests."""

import os
from collections.abc import Callable
from typing import Any

import httpx2
import pytest

from fastgate import Provider, ProviderConfig

ISSUER = "https://idp.example.com"


class FakeIdP:
    """A fake OIDC provider that counts the requests it receives.

    Attributes:
        discovery_url: The URL of the discovery document.
        jwks_url: The URL of the signing keys.
        jwks: The signing keys that the fake returns.
        metadata: The discovery document that the fake returns. A test can change it.
        calls: The URLs of the requests that the fake received, in order.
    """

    discovery_url = f"{ISSUER}/.well-known/openid-configuration"
    jwks_url = f"{ISSUER}/jwks"
    jwks: dict[str, Any] = {"keys": [{"kty": "oct", "kid": "key-1", "k": "c2VjcmV0"}]}

    def __init__(self) -> None:
        """Create a fake provider with valid metadata and no calls."""
        self.metadata: dict[str, Any] = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": self.jwks_url,
        }
        self.calls: list[str] = []

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Answer the discovery and the JWKS requests."""
        url = str(request.url)
        self.calls.append(url)
        if url == self.discovery_url:
            return httpx2.Response(200, json=self.metadata)
        if url == self.jwks_url:
            return httpx2.Response(200, json=self.jwks)
        return httpx2.Response(404)


@pytest.fixture
def anyio_backend() -> str:
    """Run the async tests on asyncio only."""
    return "asyncio"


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


@pytest.fixture
def idp() -> FakeIdP:
    """Return a fake OIDC provider."""
    return FakeIdP()


@pytest.fixture
def provider(idp: FakeIdP, make_config: Callable[..., ProviderConfig]) -> Provider:
    """Return a provider that talks to the fake OIDC provider."""
    return Provider(make_config(), transport=httpx2.MockTransport(idp.handle))
