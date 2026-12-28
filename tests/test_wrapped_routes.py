"""Tests for fastgate routes in a sub-application that is mounted inside a middleware."""

import logging
from collections.abc import Callable

import httpx2
import pytest
from conftest import FakeIdP, add_me_route, make_app, open_browser
from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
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
