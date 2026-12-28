"""Tests for the check of the provider that signed the user in."""

import logging
from collections.abc import Callable

import httpx2
import pytest
from conftest import ISSUER, SECRET_KEY, FakeIdP, SignIn, add_me_route, make_app, open_browser
from fastapi import APIRouter, FastAPI, HTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import HTTPConnection, Request
from starlette.routing import BaseRoute, Match
from starlette.types import Receive, Scope, Send

from fastgate import (
    Provider,
    ProviderConfig,
    User,
    add_session_middleware,
    create_router,
    current_user,
)

pytestmark = pytest.mark.anyio

MakeConfig = Callable[..., ProviderConfig]

OTHER_ISSUER = "https://other.example.com"


def new_app() -> FastAPI:
    """Return an application with the secret key of the `app` fixture, and no routes."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    return app


async def status_of_me(app: FastAPI, browser: httpx2.AsyncClient, path: str = "/me") -> int:
    """Return the status of a protected route of `app`, with the cookies of the browser."""
    async with open_browser(app, cookies=browser.cookies) as client:
        return (await client.get(path)).status_code


async def test_session_is_valid_after_a_restart_with_the_same_issuer(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """A new process with the same provider accepts the sessions of the old one."""
    await browser.get(await sign_in())
    app = new_app()
    app.include_router(create_router(Provider(make_config())), prefix="/auth")
    add_me_route(app)
    assert await status_of_me(app, browser) == 200


async def test_session_of_an_old_issuer_is_refused(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """After a change of the provider, the users of the old provider are signed out."""
    await browser.get(await sign_in())
    app = new_app()
    provider = Provider(make_config(issuer=OTHER_ISSUER))
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)
    assert await status_of_me(app, browser) == 401


async def test_session_of_another_client_of_the_same_issuer_is_refused(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """Two applications with one secret key and one provider do not share their sessions."""
    await browser.get(await sign_in())
    app = new_app()
    provider = Provider(make_config(client_id="other-client"))
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)
    assert await status_of_me(app, browser) == 401


async def test_session_of_each_configured_client_is_accepted(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """With two clients of one provider, a user of each one stays signed in."""
    await browser.get(await sign_in())
    app = new_app()
    for prefix, client_id in (("/other", "other-client"), ("/auth", "my-client")):
        provider = Provider(make_config(client_id=client_id))
        app.include_router(create_router(provider), prefix=prefix)
    add_me_route(app)
    assert await status_of_me(app, browser) == 200


async def test_issuer_and_client_must_be_of_the_same_provider(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """The issuer of one provider and the client ID of another one are not sufficient."""
    await browser.get(await sign_in())
    app = new_app()
    for prefix, issuer, client_id in (
        ("/one", ISSUER, "other-client"),
        ("/two", OTHER_ISSUER, "my-client"),
    ):
        provider = Provider(make_config(issuer=issuer, client_id=client_id))
        app.include_router(create_router(provider), prefix=prefix)
    add_me_route(app)
    assert await status_of_me(app, browser) == 401


@pytest.mark.parametrize(("has_routes", "status"), [(True, 401), (False, 200)])
async def test_session_without_a_client_id_needs_an_application_without_routes(
    has_routes: bool, status: int, provider: Provider
) -> None:
    """A session from an earlier version of fastgate does not have the client ID."""
    app = new_app()
    if has_routes:
        app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)

    @app.get("/old-sign-in")
    async def old_sign_in(request: Request) -> None:
        user = User(id="user-1", issuer=ISSUER)
        request.session["_fastgate_user"] = {**user.model_dump(), "exp": 2**32}

    async with open_browser(app) as c:
        await c.get("/old-sign-in")
        assert (await c.get("/me")).status_code == status


async def test_session_of_each_configured_issuer_is_accepted(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """With two providers, a user of each one stays signed in."""
    await browser.get(await sign_in())
    app = new_app()
    for prefix, issuer in (("/other", OTHER_ISSUER), ("/auth", ISSUER)):
        app.include_router(create_router(Provider(make_config(issuer=issuer))), prefix=prefix)
    add_me_route(app)
    assert await status_of_me(app, browser) == 200


async def test_issuer_check_finds_a_router_inside_another_router(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """The fastgate routes can be in a router of the application."""
    await browser.get(await sign_in())
    app = new_app()
    api = APIRouter(prefix="/api")
    api.include_router(create_router(Provider(make_config(issuer=OTHER_ISSUER))), prefix="/auth")
    app.include_router(api)
    add_me_route(app)
    assert await status_of_me(app, browser) == 401


@pytest.mark.parametrize(("issuer", "status"), [(ISSUER, 200), (OTHER_ISSUER, 401)])
async def test_issuer_check_applies_in_a_mounted_application(
    issuer: str, status: int, browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """A protected route in a sub-application uses the providers of the main application."""
    await browser.get(await sign_in())
    app = new_app()
    app.include_router(create_router(Provider(make_config(issuer=issuer))), prefix="/auth")
    admin = FastAPI()
    add_me_route(admin)
    app.mount("/admin", admin)
    assert await status_of_me(app, browser, "/admin/me") == status


@pytest.mark.parametrize(("issuer", "status"), [(ISSUER, 200), (OTHER_ISSUER, 401)])
async def test_issuer_check_finds_the_routes_of_a_mounted_application(
    issuer: str, status: int, browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """The fastgate routes can be in a sub-application."""
    await browser.get(await sign_in())
    app = new_app()
    auth = FastAPI()
    auth.include_router(create_router(Provider(make_config(issuer=issuer))))
    app.mount("/auth", auth)
    add_me_route(app)
    assert await status_of_me(app, browser) == status


async def test_application_without_the_fastgate_routes_accepts_each_issuer(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A second service that shares the cookie has no provider, so it cannot do the check."""
    await browser.get(await sign_in())
    app = new_app()
    add_me_route(app)
    assert await status_of_me(app, browser) == 200


async def test_sign_in_does_not_report_a_problem_when_the_check_works(
    browser: httpx2.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    """In a normal application, fastgate finds its routes."""
    with caplog.at_level(logging.ERROR, logger="fastgate"):
        await browser.get("/auth/login")
    assert caplog.records == []


async def test_sign_in_reports_that_the_check_cannot_work(
    provider: Provider, caplog: pytest.LogCaptureFixture
) -> None:
    """If fastgate cannot find its routes, the log says that the check is off."""
    auth = FastAPI()
    auth.include_router(create_router(provider))

    async def hidden(scope: Scope, receive: Receive, send: Send) -> None:
        await auth(scope, receive, send)

    app = new_app()
    app.mount("/auth", hidden)
    with caplog.at_level(logging.ERROR, logger="fastgate"):
        async with open_browser(app) as c:
            response = await c.get("/auth/login")
    assert response.status_code == 302
    assert "cannot find its routes" in caplog.text


def starlette_app(provider: Provider) -> FastAPI:
    """Return an application with the `SessionMiddleware` of Starlette, not the one of fastgate."""
    app = FastAPI()
    app.add_middleware(
        SessionMiddleware,
        secret_key=SECRET_KEY,
        session_cookie="__Host-fastgate_session",
        https_only=True,
    )
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)
    return app


@pytest.mark.parametrize(("issuer", "status"), [(ISSUER, 200), (OTHER_ISSUER, 401)])
async def test_issuer_check_works_with_the_session_middleware_of_starlette(
    issuer: str, status: int, idp: FakeIdP, provider: Provider, make_config: MakeConfig
) -> None:
    """The check does not need the middleware of fastgate to find the providers."""
    async with open_browser(starlette_app(provider)) as c:
        response = await c.get(idp.authorize((await c.get("/auth/login")).headers["location"]))
        assert response.status_code == 303
        assert (await c.get("/me")).status_code == 200
        after_restart = starlette_app(Provider(make_config(issuer=issuer)))
        assert await status_of_me(after_restart, c) == status


class SearchCounter(BaseRoute):
    """A route that matches no request and counts the searches for the providers."""

    def __init__(self) -> None:
        """Start with no search."""
        self.searches = 0

    @property
    def endpoint(self) -> None:
        """Count one search, which reads the endpoint of each route one time."""
        self.searches += 1

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        """Match no request."""
        return Match.NONE, {}


@pytest.mark.parametrize("idle_timeout", [None, 900])
async def test_one_request_searches_the_routes_at_most_one_time(
    idle_timeout: int | None, idp: FakeIdP, provider: Provider
) -> None:
    """The check of the provider does not repeat the search in one request."""
    app = make_app(provider, idle_timeout=idle_timeout)
    counter = SearchCounter()
    app.router.routes.append(counter)
    async with open_browser(app) as c:
        await c.get(idp.authorize((await c.get("/auth/login")).headers["location"]))
        # The sign-in route also does the check, for a user who is signed in.
        for path in ("/me", "/auth/login"):
            counter.searches = 0
            assert (await c.get(path)).status_code in (200, 302)
            assert counter.searches == 1


async def test_next_request_finds_the_routes_that_were_added(
    browser: httpx2.AsyncClient, sign_in: SignIn, make_config: MakeConfig
) -> None:
    """The result of one request does not count for the next one."""
    await browser.get(await sign_in())
    app = new_app()
    add_me_route(app)
    assert await status_of_me(app, browser) == 200
    provider = Provider(make_config(issuer=OTHER_ISSUER))
    app.include_router(create_router(provider), prefix="/auth")
    assert await status_of_me(app, browser) == 401


async def test_each_application_of_a_request_has_its_own_providers(
    make_config: MakeConfig,
) -> None:
    """Without the fastgate middleware, a mounted application changes `scope["app"]`."""
    with_issuer, with_other_issuer = FastAPI(), FastAPI()
    for app, issuer in ((with_issuer, ISSUER), (with_other_issuer, OTHER_ISSUER)):
        app.include_router(create_router(Provider(make_config(issuer=issuer))))
    user = User(id="user-1", issuer=ISSUER)
    session = {"_fastgate_user": {**user.model_dump(), "exp": 2**32, "aud": "my-client"}}
    scope = {"type": "http", "session": session, "app": with_issuer}
    assert await current_user(HTTPConnection(scope)) == user
    scope["app"] = with_other_issuer
    with pytest.raises(HTTPException):
        await current_user(HTTPConnection(scope))
