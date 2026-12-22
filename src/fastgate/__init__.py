"""User authentication for FastAPI backends, built on OpenID Connect (OIDC)."""

from fastgate.config import ProviderConfig
from fastgate.provider import Provider
from fastgate.routes import create_router
from fastgate.user import User

__all__ = ["Provider", "ProviderConfig", "User", "create_router"]
