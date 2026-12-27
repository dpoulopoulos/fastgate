"""Tests for the end of the session, with a clock that the tests control."""

from collections.abc import Awaitable, Callable
from typing import Annotated

import httpx2
import pytest
from fastapi import Depends, FastAPI, Request

from fastgate import Provider, User, add_session_middleware, create_router, current_user

pytestmark = pytest.mark.anyio

SignIn = Callable[[], Awaitable[str]]

MAX_AGE = 900
EIGHT_HOURS = 8 * 60 * 60


class Clock:
    """The time that the application, the fake provider, and the browser see."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Stop the time at a fixed moment."""
        self.now = 1_800_000_000.0
        monkeypatch.setattr("time.time", lambda: self.now)

    def advance(self, seconds: float) -> None:
        """Move the time forward."""
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Return a clock that the test moves."""
    return Clock(monkeypatch)


@pytest.fixture
def max_age() -> int:
    """Return the `max_age` of the application. A test can change it with a parameter."""
    return MAX_AGE


@pytest.fixture
def app(provider: Provider, max_age: int) -> FastAPI:
    """Return an application with a protected route, and a route that writes to the session."""
    app = FastAPI()
    add_session_middleware(
        app, secret_key="test-secret-key-with-more-than-32-characters", max_age=max_age
    )
    app.include_router(create_router(provider), prefix="/auth")

    @app.get("/me")
    async def me(user: Annotated[User, Depends(current_user)]) -> User:
        return user

    @app.post("/cart")
    async def add_to_cart(request: Request) -> None:
        request.session["cart"] = request.session.get("cart", 0) + 1

    return app


async def test_user_stays_signed_in_until_max_age(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Before the limit, the session is valid."""
    await browser.get(await sign_in())
    clock.advance(MAX_AGE - 10)
    assert (await browser.get("/me")).status_code == 200


async def test_user_is_signed_out_after_max_age(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """After the limit, the session is not valid."""
    await browser.get(await sign_in())
    clock.advance(MAX_AGE + 100)
    assert (await browser.get("/me")).status_code == 401


async def test_new_sign_in_that_does_not_finish_does_not_make_the_session_longer(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The sign-in route sends the cookie again, but the session still ends on time."""
    await browser.get(await sign_in())
    clock.advance(MAX_AGE - 10)
    response = await browser.get("/auth/login")
    assert "set-cookie" in response.headers
    clock.advance(110)
    assert (await browser.get("/me")).status_code == 401


async def test_route_that_writes_to_the_session_does_not_make_it_longer(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """An application route sends the cookie again, but the session still ends on time."""
    await browser.get(await sign_in())
    clock.advance(MAX_AGE - 10)
    response = await browser.post("/cart")
    assert "set-cookie" in response.headers
    clock.advance(110)
    assert (await browser.get("/me")).status_code == 401


async def test_many_requests_do_not_make_the_session_longer(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A person with a stolen cookie cannot keep it valid with repeated requests."""
    await browser.get(await sign_in())
    for _ in range(3):
        clock.advance(MAX_AGE - 10)
        await browser.get("/auth/login")
    assert (await browser.get("/me")).status_code == 401


async def test_new_sign_in_starts_a_new_session(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The limit counts from the last sign-in that finished."""
    await browser.get(await sign_in())
    clock.advance(MAX_AGE - 10)
    await browser.get(await sign_in())
    clock.advance(110)
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize("max_age", [14 * 24 * 60 * 60])
async def test_session_ends_after_eight_hours_also_with_a_longer_max_age(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The fixed limit of 8 hours wins over a longer `max_age`."""
    await browser.get(await sign_in())
    clock.advance(EIGHT_HOURS - 10)
    assert (await browser.get("/me")).status_code == 200
    clock.advance(20)
    assert (await browser.get("/me")).status_code == 401
