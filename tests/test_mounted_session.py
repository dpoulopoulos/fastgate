"""Tests for a mounted application that has its own `SessionMiddleware`.

The mounted application puts its session in the same ASGI scope as the one of
fastgate.
"""

from collections.abc import AsyncIterator

import httpx2
import pytest
from conftest import SignIn, make_app
from fastapi import FastAPI, Request
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, StreamingResponse

from fastgate import Provider

pytestmark = pytest.mark.anyio


def make_panel() -> FastAPI:
    """Return an application with its own session, for example an admin panel."""
    panel = FastAPI()
    panel.add_middleware(SessionMiddleware, secret_key="secret-of-the-panel")

    @panel.get("/unused")
    async def unused() -> None:
        return None

    @panel.get("/read")
    async def read(request: Request) -> str | None:
        value: str | None = request.session.get("theme")
        return value

    @panel.get("/write")
    async def write(request: Request) -> None:
        request.session["theme"] = "dark"

    @panel.get("/stream")
    async def stream(request: Request) -> StreamingResponse:
        async def parts() -> AsyncIterator[str]:
            yield "theme: "
            yield str(request.session.get("theme"))

        return StreamingResponse(parts())

    @panel.get("/task")
    async def task(request: Request) -> JSONResponse:
        def remember() -> None:
            panel.state.theme_in_task = request.session.get("theme")

        return JSONResponse(None, background=BackgroundTask(remember))

    return panel


@pytest.fixture(params=[None, 900], ids=["no-idle-timeout", "idle-timeout"])
def app(provider: Provider, request: pytest.FixtureRequest) -> FastAPI:
    """Return an application with a panel at `/panel`, with and without an idle timeout."""
    app = make_app(provider, idle_timeout=request.param)

    @app.get("/cart")
    async def cart(request: Request) -> list[str]:
        items: list[str] = request.session.get("cart", [])
        return items

    @app.post("/cart")
    async def add_to_cart(request: Request) -> None:
        request.session["cart"] = ["book"]

    app.state.panel = make_panel()
    app.mount("/panel", app.state.panel)
    return app


@pytest.fixture
async def signed_in_browser(sign_in: SignIn, browser: httpx2.AsyncClient) -> httpx2.AsyncClient:
    """Return the browser of a signed-in user who has a value in the session."""
    await browser.get(await sign_in())
    await browser.post("/cart")
    return browser


@pytest.mark.parametrize("path", ["/panel/unused", "/panel/read", "/panel/write"])
async def test_mounted_application_with_its_own_session_keeps_the_user_signed_in(
    signed_in_browser: httpx2.AsyncClient, path: str
) -> None:
    """A request to the mounted application does not change the session of fastgate."""
    assert (await signed_in_browser.get(path)).status_code == 200
    assert (await signed_in_browser.get("/me")).status_code == 200
    assert (await signed_in_browser.get("/cart")).json() == ["book"]


async def test_mounted_application_keeps_its_own_session(
    signed_in_browser: httpx2.AsyncClient,
) -> None:
    """The mounted application reads back the value that it saved."""
    await signed_in_browser.get("/panel/write")
    await signed_in_browser.get("/me")
    assert (await signed_in_browser.get("/panel/read")).json() == "dark"


async def test_mounted_application_reads_its_session_after_the_answer_started(
    app: FastAPI, signed_in_browser: httpx2.AsyncClient
) -> None:
    """A stream and a background task of the mounted application read its own session."""
    await signed_in_browser.get("/panel/write")
    assert (await signed_in_browser.get("/panel/stream")).text == "theme: dark"
    await signed_in_browser.get("/panel/task")
    assert app.state.panel.state.theme_in_task == "dark"
