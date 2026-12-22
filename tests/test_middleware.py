"""Tests for the session cookie defaults."""

from collections.abc import Awaitable, Callable

import pytest
from fastapi import FastAPI

from fastgate import add_session_middleware

pytestmark = pytest.mark.anyio

SetCookieOf = Callable[[FastAPI], Awaitable[str]]


async def test_session_cookie_has_safe_defaults(set_cookie_of: SetCookieOf) -> None:
    """The cookie is `HttpOnly`, `Secure`, and `SameSite=Lax`."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret")
    cookie = await set_cookie_of(app)
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie


async def test_session_cookie_lives_for_eight_hours_by_default(set_cookie_of: SetCookieOf) -> None:
    """The cookie lifetime is the session lifetime."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret")
    assert "max-age=28800" in await set_cookie_of(app)


async def test_session_cookie_has_its_own_name(set_cookie_of: SetCookieOf) -> None:
    """The cookie name does not collide with another session cookie of the application."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret")
    assert (await set_cookie_of(app)).startswith("fastgate_session=")


async def test_secure_flag_can_be_off_for_local_development(set_cookie_of: SetCookieOf) -> None:
    """A local application on plain HTTP can turn the `Secure` flag off."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret", https_only=False)
    assert "secure" not in await set_cookie_of(app)


async def test_idle_timeout_can_be_shorter(set_cookie_of: SetCookieOf) -> None:
    """The application can sign out a user who is not active."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret", max_age=900)
    assert "max-age=900" in await set_cookie_of(app)


def test_empty_secret_key_is_rejected() -> None:
    """With an empty secret key, anybody can forge a session."""
    with pytest.raises(ValueError, match="secret_key"):
        add_session_middleware(FastAPI(), secret_key="")
