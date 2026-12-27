"""Tests for the idle timeout of the session, with a clock that the tests control."""

from collections.abc import Awaitable, Callable
from typing import Annotated

import httpx2
import pytest
from conftest import Clock
from fastapi import Depends, FastAPI

from fastgate import Provider, User, add_session_middleware, create_router, current_user

pytestmark = pytest.mark.anyio

SignIn = Callable[[], Awaitable[str]]

IDLE_TIMEOUT = 900
MAX_AGE = 3600


@pytest.fixture
def app(provider: Provider) -> FastAPI:
    """Return an application with an idle timeout, a public route, and a protected route."""
    app = FastAPI()
    add_session_middleware(
        app,
        secret_key="test-secret-key-with-more-than-32-characters",
        max_age=MAX_AGE,
        idle_timeout=IDLE_TIMEOUT,
    )
    app.include_router(create_router(provider), prefix="/auth")

    @app.get("/")
    async def home() -> dict[str, str]:
        return {"page": "home"}

    @app.get("/me")
    async def me(user: Annotated[User, Depends(current_user)]) -> User:
        return user

    return app


async def test_idle_user_is_signed_out(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A user who makes no request for the idle timeout is signed out."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    assert (await browser.get("/me")).status_code == 401


async def test_user_is_signed_in_until_the_idle_timeout(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Before the idle timeout, the session is valid."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT - 10)
    assert (await browser.get("/me")).status_code == 200


async def test_active_user_stays_signed_in(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Each request starts the idle time again."""
    await browser.get(await sign_in())
    for _ in range(3):
        clock.advance(IDLE_TIMEOUT - 10)
        assert (await browser.get("/me")).status_code == 200


async def test_request_to_a_public_route_is_activity(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A route that does not use `current_user` also starts the idle time again."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT - 10)
    await browser.get("/")
    clock.advance(IDLE_TIMEOUT - 10)
    assert (await browser.get("/me")).status_code == 200


async def test_active_user_is_signed_out_at_max_age(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Activity does not move the fixed end of the session."""
    await browser.get(await sign_in())
    for _ in range(4):
        clock.advance(IDLE_TIMEOUT - 10)
        assert (await browser.get("/me")).status_code == 200
    clock.advance(IDLE_TIMEOUT - 10)
    assert (await browser.get("/me")).status_code == 401


async def test_request_after_the_idle_timeout_does_not_start_the_session_again(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A session that ended stays ended, also after more requests."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    await browser.get("/")
    assert (await browser.get("/me")).status_code == 401


async def test_new_sign_in_after_the_idle_timeout_works(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A user who was signed out for no activity can sign in again."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    await browser.get(await sign_in())
    assert (await browser.get("/me")).status_code == 200


async def test_request_of_a_signed_in_user_sends_the_cookie_again(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The time of the last request is in the cookie, so each answer has a new cookie."""
    await browser.get(await sign_in())
    clock.advance(60)
    assert "set-cookie" in (await browser.get("/me")).headers


async def test_visitor_who_is_not_signed_in_gets_no_cookie(browser: httpx2.AsyncClient) -> None:
    """The idle timeout does not start a session for a visitor."""
    assert "set-cookie" not in (await browser.get("/")).headers


async def test_sign_out_still_deletes_the_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The idle timeout does not write the user back at sign-out."""
    await browser.get(await sign_in())
    await browser.post("/auth/logout")
    assert "fastgate_session" not in browser.cookies
    assert (await browser.get("/me")).status_code == 401
