"""Tests for fastgate routes in a sub-application that is mounted inside a middleware."""

import logging
from collections.abc import Callable
from types import SimpleNamespace

import httpx2
import pytest
from conftest import FakeIdP, add_me_route, make_app, open_browser
from fastapi import FastAPI
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import PlainTextResponse
from starlette.routing import Mount
from starlette.types import ASGIApp, Receive, Scope, Send

from fastgate import Provider, ProviderConfig, create_router

pytestmark = pytest.mark.anyio

MakeConfig = Callable[..., ProviderConfig]


@pytest.fixture
def api(idp: FakeIdP, make_config: MakeConfig) -> FastAPI:
    """Return a sub-application with its own client of the same issuer."""
    config = make_config(
        client_id="api-client", redirect_uri="https://app.example.com/api/auth/callback"
    )
    api = FastAPI()
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    api.include_router(create_router(provider), prefix="/auth")
    add_me_route(api)
    return api


def cors(app: ASGIApp) -> ASGIApp:
    """Wrap an application in one middleware."""
    return CORSMiddleware(app, allow_origins=["https://ui.example.com"])


def cors_and_gzip(app: ASGIApp) -> ASGIApp:
    """Wrap an application in two middlewares."""
    return cors(GZipMiddleware(app))


@pytest.mark.parametrize("wrap", [cors, cors_and_gzip])
async def test_user_can_sign_in_to_an_application_behind_a_middleware(
    wrap: Callable[[ASGIApp], ASGIApp], idp: FakeIdP, provider: Provider, api: FastAPI
) -> None:
    """The main application and the sub-application each accept their own client."""
    app = make_app(provider)
    app.mount("/api", wrap(api))
    async with open_browser(app) as c:
        for login, me in (("/api/auth/login", "/api/me"), ("/auth/login", "/me")):
            location = (await c.get(login)).headers["location"]
            assert (await c.get(idp.authorize(location))).status_code == 303
            assert (await c.get(me)).status_code == 200


class LegacyApp:
    """An application of another framework. Its route keeps it in `app`, as in Bottle."""

    def __init__(self) -> None:
        """Make an application with one route."""
        self.routes = [SimpleNamespace(app=self)]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Answer each request with the same text."""
        await PlainTextResponse("legacy")(scope, receive, send)


def app_that_mounts_itself() -> FastAPI:
    """Return an application that also answers at `/latest`."""
    app = FastAPI()
    app.mount("/latest", app)
    return app


@pytest.mark.parametrize("new_application", [LegacyApp, app_that_mounts_itself])
async def test_sign_in_works_next_to_an_application_that_leads_back_to_itself(
    new_application: Callable[[], ASGIApp], idp: FakeIdP, provider: Provider
) -> None:
    """The search for the fastgate routes ends, also if the routes make a circle."""
    app = make_app(provider)
    app.mount("/legacy", new_application())
    async with open_browser(app) as c:
        location = (await c.get("/auth/login")).headers["location"]
        assert (await c.get(idp.authorize(location))).status_code == 303
        assert (await c.get("/me")).status_code == 200


async def test_search_finds_the_routes_of_a_mount_with_a_function_as_middleware(
    provider: Provider, api: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    """The function hides the application, but the mount still gives its routes."""

    def transparent(app: ASGIApp) -> ASGIApp:
        async def call(scope: Scope, receive: Receive, send: Send) -> None:
            await app(scope, receive, send)

        return call

    app = make_app(provider)
    app.router.routes.append(Mount("/api", app=api, middleware=[Middleware(transparent)]))
    with caplog.at_level(logging.ERROR, logger="fastgate"):
        async with open_browser(app) as c:
            assert (await c.get("/api/auth/login")).status_code == 302
    assert caplog.records == []


async def test_sign_in_reports_the_client_that_a_wrapper_hides(
    provider: Provider, api: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    """The routes of the same issuer with a different client ID are not sufficient."""

    async def hidden(scope: Scope, receive: Receive, send: Send) -> None:
        await api(scope, receive, send)

    app = make_app(provider)
    app.mount("/api", hidden)
    with caplog.at_level(logging.ERROR, logger="fastgate"):
        async with open_browser(app) as c:
            assert (await c.get("/auth/login")).status_code == 302
            assert caplog.records == []
            assert (await c.get("/api/auth/login")).status_code == 302
    assert "cannot find its routes" in caplog.text
