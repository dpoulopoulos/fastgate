"""User authentication for FastAPI backends, built on OpenID Connect (OIDC)."""

from fastgate.config import ProviderConfig
from fastgate.provider import Provider

__all__ = ["Provider", "ProviderConfig"]
