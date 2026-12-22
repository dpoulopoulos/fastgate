"""User authentication for FastAPI backends, built on OpenID Connect (OIDC)."""

from fastgate.config import ProviderConfig
from fastgate.dependencies import current_user
from fastgate.middleware import add_session_middleware
from fastgate.provider import Provider
from fastgate.routes import create_router
from fastgate.user import User

__all__ = [
    "Provider",
    "ProviderConfig",
    "User",
    "add_session_middleware",
    "create_router",
    "current_user",
]
