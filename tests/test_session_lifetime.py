"""Tests for the end of the session, with a clock that the tests control."""

import httpx2
import pytest
from conftest import SECRET_KEY, Clock, SignIn, make_app, open_browser
from fastapi import FastAPI, Request
from itsdangerous import TimestampSigner

from fastgate import Provider, add_session_middleware

pytestmark = pytest.mark.anyio


MAX_AGE = 900
EIGHT_HOURS = 8 * 60 * 60


@pytest.fixture
def max_age() -> int:
    """Return the `max_age` of the application. A test can change it with a parameter."""
    return MAX_AGE


@pytest.fixture
def app(provider: Provider, max_age: int) -> FastAPI:
    """Return the application of the tests, with a route that writes to the session."""
    app = make_app(provider, max_age=max_age)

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


@pytest.mark.parametrize(
    ("seconds_behind", "status_code"), [(0.01, 200), (1, 200), (120, 200), (121, 401)]
)
async def test_session_cookie_from_a_clock_that_is_ahead_is_valid_for_two_minutes(
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    clock: Clock,
    seconds_behind: float,
    status_code: int,
) -> None:
    """The clocks of two servers are never equal, so a cookie from the future can be valid."""
    await browser.get(await sign_in())
    clock.advance(-seconds_behind)
    assert (await browser.get("/me")).status_code == status_code


async def test_write_at_a_server_that_is_behind_does_not_sign_the_user_out(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A refused cookie would give an empty session, which then replaces the cookie."""
    await browser.get(await sign_in())
    clock.advance(-1)
    await browser.post("/cart")
    clock.advance(60)
    assert (await browser.get("/me")).status_code == 200


async def test_session_cookie_is_signed_with_the_same_text_of_the_key_as_in_starlette() -> None:
    """Starlette signs with `str(secret_key)`, which a `str` subclass can change."""

    class Key(str):
        def __str__(self) -> str:
            return "the-text-of-the-key-that-starlette-signs-with"

    app = FastAPI()
    add_session_middleware(app, secret_key=Key(SECRET_KEY))

    @app.get("/theme")
    async def set_theme(request: Request) -> None:
        request.session["theme"] = "dark"

    async with open_browser(app) as browser:
        cookie = (await browser.get("/theme")).cookies["__Host-fastgate_session"]
    assert TimestampSigner(str(Key(SECRET_KEY))).validate(cookie)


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


async def test_values_of_a_visitor_end_also_if_the_client_keeps_the_cookie(clock: Clock) -> None:
    """A browser deletes the cookie after `max_age`. fastgate must not rely on this."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, max_age=MAX_AGE)

    @app.get("/theme")
    async def theme(request: Request, new: str | None = None) -> str | None:
        if new is not None:
            request.session["theme"] = new
        return request.session.get("theme")

    async with open_browser(app) as browser:
        ((name, value),) = (await browser.get("/theme?new=dark")).cookies.items()
        browser.cookies.clear()
        cookie = {"cookie": f"{name}={value}"}
        clock.advance(MAX_AGE)
        assert (await browser.get("/theme", headers=cookie)).json() == "dark"
        clock.advance(1)
        assert (await browser.get("/theme", headers=cookie)).json() is None
