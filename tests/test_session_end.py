"""Tests for the session values of the application after the session of the user ends."""

from collections.abc import Awaitable, Callable
from typing import Annotated, Any

import httpx2
import pytest
from conftest import Clock, FakeIdP
from fastapi import Depends, FastAPI, Request

from fastgate import (
    Provider,
    ProviderConfig,
    User,
    add_session_middleware,
    create_router,
    current_user,
)

pytestmark = pytest.mark.anyio

SignIn = Callable[[], Awaitable[str]]
ReadSession = Callable[[httpx2.Response], dict[str, Any]]

MAX_AGE = 3600
IDLE_TIMEOUT = 900
SECRET_KEY = "test-secret-key-with-more-than-32-characters"


def make_app(provider: Provider, **session_options: int) -> FastAPI:
    """Return an application that keeps a note of the user, and a cart, in the session."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, **session_options)
    app.include_router(create_router(provider), prefix="/auth")

    @app.get("/me")
    async def me(user: Annotated[User, Depends(current_user)]) -> User:
        return user

    @app.post("/note", dependencies=[Depends(current_user)])
    async def write_note(request: Request) -> None:
        request.session["note"] = "The note of Ada"

    @app.get("/note")
    async def read_note(request: Request) -> dict[str, Any]:
        return {"note": request.session.get("note"), "cart": request.session.get("cart")}

    @app.post("/cart")
    async def add_to_cart(request: Request) -> None:
        request.session["cart"] = "book"

    return app


@pytest.fixture
def session_options() -> dict[str, int]:
    """Return the session options of the application. A test can change them with a parameter."""
    return {"max_age": MAX_AGE, "idle_timeout": IDLE_TIMEOUT}


@pytest.fixture
def app(provider: Provider, session_options: dict[str, int]) -> FastAPI:
    """Return the application with the note and the cart."""
    return make_app(provider, **session_options)


# The note is saved some time after the sign-in. The application then sends the
# cookie again, so the browser keeps the cookie for longer than the session lives.
BEFORE_THE_NOTE = 1000
LIMITS = pytest.mark.parametrize(
    ("session_options", "seconds"),
    [
        ({"max_age": 2 * MAX_AGE, "idle_timeout": MAX_AGE}, MAX_AGE + 1),
        ({"max_age": MAX_AGE}, MAX_AGE + 1 - BEFORE_THE_NOTE),
        ({}, 8 * 60 * 60 + 1 - BEFORE_THE_NOTE),
    ],
    ids=["idle timeout", "max_age", "eight hours"],
)


@LIMITS
async def test_note_is_gone_after_a_time_limit(
    seconds: int, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A public route cannot read the values of a user after a time limit ended the session."""
    await browser.get(await sign_in())
    clock.advance(BEFORE_THE_NOTE)
    await browser.post("/note")
    assert (await browser.get("/note")).json()["note"] == "The note of Ada"
    clock.advance(seconds)
    assert (await browser.get("/note")).json()["note"] is None
    assert (await browser.get("/me")).status_code == 401


@LIMITS
async def test_cookie_holds_no_values_after_a_time_limit(
    seconds: int, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The first request after the limit deletes the cookie, so the values do not stay there."""
    await browser.get(await sign_in())
    clock.advance(BEFORE_THE_NOTE)
    await browser.post("/note")
    clock.advance(seconds)
    assert "fastgate_session" in browser.cookies
    response = await browser.get("/note")
    assert response.headers["set-cookie"].startswith("fastgate_session=null;")
    assert "fastgate_session" not in browser.cookies


async def test_note_stays_while_the_session_is_live(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Before a limit, the values of the application are not touched."""
    await browser.get(await sign_in())
    await browser.post("/note")
    clock.advance(IDLE_TIMEOUT - 1)
    assert (await browser.get("/note")).json()["note"] == "The note of Ada"


async def test_values_of_a_visitor_stay(browser: httpx2.AsyncClient, clock: Clock) -> None:
    """A visitor who never signed in has no session that can end."""
    await browser.post("/cart")
    clock.advance(IDLE_TIMEOUT + 1)
    assert (await browser.get("/note")).json()["cart"] == "book"


@pytest.mark.parametrize("session_options", [{"max_age": 900}])
async def test_sign_in_in_progress_can_finish_after_the_old_session_ended(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The end of the old session removes the note, but not the values of a new sign-in."""
    await browser.get(await sign_in())
    await browser.post("/note")
    clock.advance(800)
    callback_url = await sign_in()
    clock.advance(200)
    assert (await browser.get(callback_url)).status_code == 303
    assert (await browser.get("/me")).status_code == 200
    assert (await browser.get("/note")).json()["note"] is None


async def test_note_is_gone_after_a_change_of_the_provider(
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    make_config: Callable[..., ProviderConfig],
) -> None:
    """A user of the old provider is signed out, and the values do not stay."""
    await browser.get(await sign_in())
    await browser.post("/note")
    new_provider = Provider(
        make_config(issuer="https://new-idp.example.com"),
        transport=httpx2.MockTransport(idp.handle),
    )
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=make_app(new_provider)),
        base_url="https://app.example.com",
        cookies=browser.cookies,
    ) as browser_after_the_change:
        assert (await browser_after_the_change.get("/note")).json()["note"] is None
        assert (await browser_after_the_change.get("/me")).status_code == 401
