"""User authentication for FastAPI backends, built on OpenID Connect (OIDC)."""

from fastgate.config import ProviderConfig
from fastgate.provider import Provider
from fastgate.routes import create_router

__all__ = ["Provider", "ProviderConfig", "create_router"]
