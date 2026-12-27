"""Tests for the session cookie defaults."""

from collections.abc import Awaitable, Callable

import httpx2
import pytest
from fastapi import FastAPI
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware

from fastgate import add_session_middleware

pytestmark = pytest.mark.anyio

SetCookieOf = Callable[[FastAPI], Awaitable[str]]
SignIn = Callable[[], Awaitable[str]]


async def test_session_cookie_has_safe_defaults(set_cookie_of: SetCookieOf) -> None:
    """The cookie is `HttpOnly`, `Secure`, and `SameSite=Lax`."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")
    cookie = await set_cookie_of(app)
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie


async def test_session_cookie_lives_for_eight_hours_by_default(set_cookie_of: SetCookieOf) -> None:
    """The cookie lifetime is the session lifetime."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")
    assert "max-age=28800" in await set_cookie_of(app)


async def test_session_cookie_has_its_own_name(set_cookie_of: SetCookieOf) -> None:
    """The cookie has the name that the documentation gives."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")
    assert (await set_cookie_of(app)).startswith("fastgate_session=")


async def test_secure_flag_can_be_off_for_local_development(set_cookie_of: SetCookieOf) -> None:
    """A local application on plain HTTP can turn the `Secure` flag off."""
    app = FastAPI()
    add_session_middleware(
        app, secret_key="test-secret-key-with-more-than-32-characters", https_only=False
    )
    assert "secure" not in await set_cookie_of(app)


async def test_cookie_lifetime_can_be_shorter(set_cookie_of: SetCookieOf) -> None:
    """The application can make the cookie live for a shorter time."""
    app = FastAPI()
    add_session_middleware(
        app, secret_key="test-secret-key-with-more-than-32-characters", max_age=900
    )
    assert "max-age=900" in await set_cookie_of(app)


async def test_request_after_sign_in_does_not_renew_the_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The cookie lifetime starts at sign-in, and a later request does not make it longer."""
    assert "set-cookie" in (await browser.get(await sign_in())).headers
    response = await browser.get("/me")
    assert response.status_code == 200
    assert "set-cookie" not in response.headers


def test_empty_secret_key_is_rejected() -> None:
    """With an empty secret key, anybody can forge a session."""
    with pytest.raises(ValueError, match="secret_key"):
        add_session_middleware(FastAPI(), secret_key="")


def test_second_session_middleware_is_rejected() -> None:
    """Starlette has one session for each request, so two middlewares overwrite each other."""
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="app-secret")
    with pytest.raises(RuntimeError, match="already has a SessionMiddleware"):
        add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")


def test_session_middleware_cannot_be_added_twice() -> None:
    """A second call is the same mistake as a second middleware."""
    app = FastAPI()
    add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")
    with pytest.raises(RuntimeError, match="already has a SessionMiddleware"):
        add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")


def test_another_middleware_is_not_a_problem() -> None:
    """Only a second session middleware is refused."""
    app = FastAPI()
    app.add_middleware(GZipMiddleware)
    add_session_middleware(app, secret_key="test-secret-key-with-more-than-32-characters")
