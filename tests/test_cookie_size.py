"""Tests for the warning about a session cookie that a browser ignores."""

import logging

import httpx2
import pytest
from conftest import SECRET_KEY, Clock, FakeIdP, make_app, open_browser
from fastapi import FastAPI, Request

from fastgate import Provider, add_session_middleware

pytestmark = pytest.mark.anyio

# The most bytes that a browser accepts for the name and the value of a cookie.
LIMIT = 4096


def add_cart_routes(app: FastAPI) -> FastAPI:
    """Add routes that write to the session and clear it. Return the application."""

    @app.get("/cart")
    async def cart(request: Request, size: int) -> None:
        request.session["cart"] = "x" * size

    @app.get("/empty")
    async def empty(request: Request) -> None:
        request.session.clear()

    return app


def cart_app(**session_options: object) -> FastAPI:
    """Return an application with the session middleware of fastgate and the cart routes."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, **session_options)  # type: ignore[arg-type]
    return add_cart_routes(app)


def size_of_cookie(response: httpx2.Response) -> int:
    """Return the bytes of the name and the value of the cookie that the answer sets."""
    name, _, value = response.headers["set-cookie"].partition(";")[0].partition("=")
    return len(name) + len(value)


def warnings_of(caplog: pytest.LogCaptureFixture) -> list[str]:
    """Return the text of each warning of fastgate."""
    return [
        record.getMessage()
        for record in caplog.records
        if record.name == "fastgate" and record.levelno == logging.WARNING
    ]


@pytest.mark.parametrize("https_only", [True, False])
async def test_a_session_cookie_that_is_too_large_gives_a_warning(
    https_only: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """The warning gives the size of the cookie, and no value of the session."""
    async with open_browser(cart_app(https_only=https_only)) as browser:
        response = await browser.get("/cart", params={"size": 5000})

    assert response.status_code == 200
    (text,) = warnings_of(caplog)
    assert f"has {size_of_cookie(response)} bytes" in text
    assert "x" * 10 not in text


@pytest.mark.parametrize(("size", "warns"), [(LIMIT, False), (LIMIT + 1, True)])
async def test_the_warning_starts_above_the_limit_of_the_browser(
    size: int, warns: bool, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    """A browser accepts 4,096 bytes of name and value, and ignores one byte more."""
    # The clock stops, so the same values always give a cookie of the same size.
    params = {"size": 2900}
    async with open_browser(cart_app(cookie_name="a")) as browser:
        probe = size_of_cookie(await browser.get("/cart", params=params))
    # A longer name makes the cookie exactly as large as the test needs.
    app = cart_app(cookie_name="a" * (1 + size - probe))

    async with open_browser(app) as browser:
        response = await browser.get("/cart", params=params)

    assert size_of_cookie(response) == size
    assert len(warnings_of(caplog)) == warns


async def test_an_accepted_or_deleted_session_cookie_gives_no_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A small session, and then the deletion of its cookie, give no warning."""
    async with open_browser(cart_app()) as browser:
        await browser.get("/cart", params={"size": 100})
        deletion = await browser.get("/empty")

    assert "expires=Thu, 01 Jan 1970" in deletion.headers["set-cookie"]
    assert warnings_of(caplog) == []


async def test_a_mounted_application_warns_about_its_own_cookie_one_time(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The outer middleware does not warn again about the cookie of the inner one."""
    app = cart_app()
    app.mount("/admin", cart_app(cookie_name="admin"))

    async with open_browser(app) as browser:
        await browser.get("/admin/cart", params={"size": 5000})

    assert len(warnings_of(caplog)) == 1


async def test_a_user_that_is_too_large_for_the_cookie_gives_a_warning_at_the_sign_in(
    idp: FakeIdP, provider: Provider, caplog: pytest.LogCaptureFixture
) -> None:
    """A user with a long name can make the cookie too large with no other values."""
    idp.claims["name"] = "\U0001f600" * 255

    async with open_browser(make_app(provider)) as browser:
        login = await browser.get("/auth/login")
        await browser.get(idp.authorize(login.headers["location"]))

    assert len(warnings_of(caplog)) == 1


async def test_a_large_session_of_a_visitor_does_not_stop_the_sign_in(
    idp: FakeIdP, provider: Provider, caplog: pytest.LogCaptureFixture
) -> None:
    """Sign-in removes the values of the visitor, so they do not count for the new session."""
    async with open_browser(add_cart_routes(make_app(provider))) as browser:
        await browser.get("/cart", params={"size": 2900})
        login = await browser.get("/auth/login")
        callback = await browser.get(idp.authorize(login.headers["location"]))
        me = await browser.get("/me")

    assert callback.status_code == 303
    assert me.status_code == 200
    assert warnings_of(caplog) == []
