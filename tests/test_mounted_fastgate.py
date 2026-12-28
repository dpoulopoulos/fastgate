"""Tests for a mounted application that uses fastgate.

The mounted application gets the same ASGI scope as the outer one. Each of the
two has its own session, with its own cookie name, secret key, and client ID.
"""

from collections.abc import AsyncIterator, Awaitable, Callable

import httpx2
import pytest
from conftest import Clock, FakeIdP, add_me_route
from fastapi import FastAPI, Request
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, StreamingResponse

from fastgate import (
    Provider,
    ProviderConfig,
    add_session_middleware,
    create_router,
)

pytestmark = pytest.mark.anyio

IDLE_TIMEOUT = 900
# The idle timeout of the outer application and the one of the mounted application.
TIMEOUTS = [
    pytest.param((outer, inner), id=f"outer-{outer}-panel-{inner}")
    for outer in (None, IDLE_TIMEOUT)
    for inner in (None, IDLE_TIMEOUT)
]

MakeApplication = Callable[[str, str, str, int | None], FastAPI]
SignInAt = Callable[[str], Awaitable[None]]


@pytest.fixture
def make_application(idp: FakeIdP, make_config: Callable[..., ProviderConfig]) -> MakeApplication:
    """Return a function that makes an application with its own fastgate session.

    The arguments are the name of the application, the path where it is
    mounted, its client ID, and its idle timeout.
    """

    def _make_application(
        name: str, prefix: str, client_id: str, idle_timeout: int | None
    ) -> FastAPI:
        config = make_config(
            client_id=client_id,
            redirect_uri=f"https://app.example.com{prefix}/auth/callback",
        )
        provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
        app = FastAPI()
        add_session_middleware(
            app,
            secret_key=f"secret-key-of-the-application-{name}",
            cookie_name=name,
            idle_timeout=idle_timeout,
        )
        app.include_router(create_router(provider), prefix="/auth")
        add_me_route(app)
        add_cart_routes(app)
        add_name_routes(app, name)

        @app.get("/fail")
        async def fail() -> None:
            raise RuntimeError("The route failed.")

        return app

    return _make_application


def add_cart_routes(app: FastAPI) -> None:
    """Add the routes that write and read a value in the session."""

    @app.get("/cart")
    async def cart(request: Request) -> list[str]:
        items: list[str] = request.session.get("cart", [])
        return items

    @app.post("/cart")
    async def add_to_cart(request: Request) -> None:
        request.session["cart"] = ["book"]


def add_name_routes(app: FastAPI, name: str) -> None:
    """Add the routes that save the name of the application, and read it late.

    `/stream` and `/task` read the session after the answer started.
    """

    @app.post("/name")
    async def save_name(request: Request) -> None:
        request.session["name"] = name

    @app.get("/stream")
    async def stream(request: Request) -> StreamingResponse:
        async def parts() -> AsyncIterator[str]:
            yield "name: "
            yield str(request.session.get("name"))

        return StreamingResponse(parts())

    @app.get("/task")
    async def task(request: Request) -> JSONResponse:
        def remember() -> None:
            app.state.name_in_task = request.session.get("name")

        return JSONResponse(None, background=BackgroundTask(remember))


@pytest.fixture
async def browser(idp: FakeIdP, app: FastAPI) -> AsyncIterator[httpx2.AsyncClient]:
    """Return a browser that gets the status 500 for a route that fails."""
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="https://app.example.com",
        mounts={"all://idp.example.com": httpx2.MockTransport(idp.handle)},
    ) as client:
        yield client


@pytest.fixture
def sign_in_at(idp: FakeIdP, browser: httpx2.AsyncClient) -> SignInAt:
    """Return a function that signs the user in to the application at a path."""

    async def _sign_in_at(prefix: str) -> None:
        response = await browser.get(f"{prefix}/auth/login")
        callback = await browser.get(idp.authorize(response.headers["location"]))
        assert callback.status_code == 303

    return _sign_in_at


class TestFastgateMountsFastgate:
    """Both applications use fastgate, with and without an idle timeout."""

    @pytest.fixture(params=TIMEOUTS)
    def app(self, make_application: MakeApplication, request: pytest.FixtureRequest) -> FastAPI:
        """Return an application with a panel at `/panel`."""
        outer_timeout, panel_timeout = request.param
        app = make_application("main", "", "my-client", outer_timeout)
        panel = make_application("panel", "/panel", "panel-client", panel_timeout)
        app.mount("/panel", panel)
        app.state.panel = panel
        return app

    @pytest.fixture
    async def signed_in_to_main(self, sign_in_at: SignInAt, browser: httpx2.AsyncClient) -> None:
        """Sign the user in to the outer application, with a value in the session."""
        await sign_in_at("")
        await browser.post("/cart")

    @pytest.mark.usefixtures("signed_in_to_main")
    @pytest.mark.parametrize("path", ["/panel/me", "/panel/cart", "/panel/fail"])
    async def test_request_to_the_panel_keeps_the_user_signed_in(
        self, browser: httpx2.AsyncClient, path: str
    ) -> None:
        """A visitor of the panel does not change the session of the outer application."""
        await browser.get(path)
        assert (await browser.get("/me")).status_code == 200
        assert (await browser.get("/cart")).json() == ["book"]

    @pytest.mark.usefixtures("signed_in_to_main")
    async def test_each_application_keeps_its_own_session(
        self, sign_in_at: SignInAt, browser: httpx2.AsyncClient
    ) -> None:
        """A sign-in and a sign-out at the panel do not change the outer session."""
        await sign_in_at("/panel")
        for _ in range(2):
            assert (await browser.get("/panel/me")).status_code == 200
            assert (await browser.get("/me")).status_code == 200
        assert (await browser.get("/cart")).json() == ["book"]

        await browser.post("/panel/auth/logout")
        assert (await browser.get("/panel/me")).status_code == 401
        assert (await browser.get("/me")).status_code == 200
        assert (await browser.get("/cart")).json() == ["book"]

    async def test_panel_reads_its_session_after_the_answer_started(
        self, app: FastAPI, browser: httpx2.AsyncClient
    ) -> None:
        """A stream and a background task of the panel read the session of the panel."""
        await browser.post("/name")
        await browser.post("/panel/name")
        assert (await browser.get("/panel/stream")).text == "name: panel"
        await browser.get("/panel/task")
        assert app.state.panel.state.name_in_task == "panel"

    @pytest.mark.usefixtures("signed_in_to_main")
    async def test_sign_out_of_the_outer_application_keeps_the_panel_session(
        self, sign_in_at: SignInAt, browser: httpx2.AsyncClient
    ) -> None:
        """The user of the panel stays signed in."""
        await sign_in_at("/panel")
        await browser.post("/auth/logout")
        assert (await browser.get("/me")).status_code == 401
        assert (await browser.get("/panel/me")).status_code == 200

    @pytest.mark.parametrize(
        "app",
        [(None, IDLE_TIMEOUT), (IDLE_TIMEOUT, IDLE_TIMEOUT)],
        ids=["outer-None", f"outer-{IDLE_TIMEOUT}"],
        indirect=True,
    )
    async def test_idle_panel_session_does_not_end_the_outer_one(
        self, sign_in_at: SignInAt, browser: httpx2.AsyncClient, clock: Clock
    ) -> None:
        """Requests to the outer application are not activity in the panel."""
        await sign_in_at("")
        await sign_in_at("/panel")
        for _ in range(2):
            clock.advance(IDLE_TIMEOUT - 10)
            assert (await browser.get("/me")).status_code == 200
        assert (await browser.get("/panel/me")).status_code == 401
        assert (await browser.get("/me")).status_code == 200


class TestStarletteMountsFastgate:
    """The outer application has the `SessionMiddleware` of Starlette."""

    @pytest.fixture(params=[None, IDLE_TIMEOUT], ids=["no-idle-timeout", "idle-timeout"])
    def app(self, make_application: MakeApplication, request: pytest.FixtureRequest) -> FastAPI:
        """Return an application with a fastgate application at `/panel`."""
        app = FastAPI()
        app.add_middleware(SessionMiddleware, secret_key="secret-of-the-main-application")
        add_cart_routes(app)

        @app.get("/session")
        async def session(request: Request) -> list[str]:
            return list(request.session)

        app.mount("/panel", make_application("panel", "/panel", "panel-client", request.param))
        return app

    async def test_each_application_keeps_its_own_session(
        self, sign_in_at: SignInAt, browser: httpx2.AsyncClient
    ) -> None:
        """A sign-in and a sign-out at the panel do not change the outer session."""
        await browser.post("/cart")
        await sign_in_at("/panel")
        assert (await browser.get("/panel/me")).status_code == 200
        assert (await browser.get("/session")).json() == ["cart"]

        await browser.post("/panel/auth/logout")
        assert (await browser.get("/panel/me")).status_code == 401
        assert (await browser.get("/cart")).json() == ["book"]

    async def test_failed_route_of_the_panel_keeps_the_outer_session(
        self, sign_in_at: SignInAt, browser: httpx2.AsyncClient
    ) -> None:
        """The answer with the status 500 does not save the session of the panel."""
        await browser.post("/cart")
        await sign_in_at("/panel")
        assert (await browser.get("/panel/fail")).status_code == 500
        assert (await browser.get("/session")).json() == ["cart"]
