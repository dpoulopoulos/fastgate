"""Tests for a mounted application that has its own session.

The main application is for the staff, and the mounted portal is for the
customers. The two have the same secret key, which is a mistake of the
developer that fastgate cannot see.
"""

from collections.abc import Callable

import httpx2
import pytest
from conftest import SECRET_KEY, Clock, FakeIdP, add_me_route, make_app, open_browser
from fastapi import FastAPI, Request
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Mount
from starlette.types import ASGIApp, Receive, Scope, Send

from fastgate import Provider, ProviderConfig, add_session_middleware, create_router

pytestmark = pytest.mark.anyio

MountPortal = Callable[..., None]


@pytest.fixture
def portal(idp: FakeIdP, make_config: Callable[..., ProviderConfig]) -> FastAPI:
    """Return the portal with its own client, but with no session middleware yet."""
    config = make_config(
        client_id="portal-client", redirect_uri="https://app.example.com/portal/auth/callback"
    )
    portal = FastAPI()
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    portal.include_router(create_router(provider), prefix="/auth")
    add_me_route(portal)
    return portal


def add_fastgate_session(app: FastAPI, portal: FastAPI, idle_timeout: int | None) -> None:
    """Mount a portal that calls `add_session_middleware`."""
    add_session_middleware(
        portal, secret_key=SECRET_KEY, cookie_name="portal", idle_timeout=idle_timeout
    )
    app.mount("/portal", portal)


def add_fastgate_session_behind_cors(
    app: FastAPI, portal: FastAPI, idle_timeout: int | None
) -> None:
    """Mount that portal inside a middleware."""
    add_session_middleware(
        portal, secret_key=SECRET_KEY, cookie_name="portal", idle_timeout=idle_timeout
    )
    app.mount("/portal", CORSMiddleware(portal, allow_origins=["https://ui.example.com"]))


def starlette_session(app: ASGIApp) -> SessionMiddleware:
    """Wrap an application in the `SessionMiddleware` of Starlette."""
    return SessionMiddleware(
        app, secret_key=SECRET_KEY, session_cookie="__Host-portal_session", https_only=True
    )


def add_starlette_session(app: FastAPI, portal: FastAPI, idle_timeout: int | None) -> None:
    """Mount a portal that adds the middleware of Starlette with `add_middleware`."""
    portal.add_middleware(
        SessionMiddleware,
        secret_key=SECRET_KEY,
        session_cookie="__Host-portal_session",
        https_only=True,
    )
    app.mount("/portal", portal)


def wrap_in_starlette_session(app: FastAPI, portal: FastAPI, idle_timeout: int | None) -> None:
    """Mount a portal inside the middleware of Starlette."""
    app.mount("/portal", starlette_session(portal))


def mount_with_starlette_session(app: FastAPI, portal: FastAPI, idle_timeout: int | None) -> None:
    """Give the middleware of Starlette to the mount."""
    middleware = Middleware(
        SessionMiddleware,
        secret_key=SECRET_KEY,
        session_cookie="__Host-portal_session",
        https_only=True,
    )
    app.router.routes.append(Mount("/portal", app=portal, middleware=[middleware]))


@pytest.fixture(
    params=[
        add_fastgate_session,
        add_fastgate_session_behind_cors,
        add_starlette_session,
        wrap_in_starlette_session,
        mount_with_starlette_session,
    ]
)
def mount_portal(request: pytest.FixtureRequest) -> MountPortal:
    """Return each way to mount a portal with its own session."""
    mount: MountPortal = request.param
    return mount


async def sign_in(idp: FakeIdP, browser: httpx2.AsyncClient, prefix: str) -> None:
    """Sign the user in to the application at a path."""
    response = await browser.get(f"{prefix}/auth/login")
    callback = await browser.get(idp.authorize(response.headers["location"]))
    assert callback.status_code == 303


def rename_portal_cookies(browser: httpx2.AsyncClient) -> None:
    """Give the cookies of the portal the names of the cookies of the main application."""
    cookies = {cookie.name: cookie.value for cookie in browser.cookies.jar}
    browser.cookies.clear()
    for name, value in cookies.items():
        renamed = name.replace("__Host-portal_", "__Host-fastgate_")
        assert value is not None
        browser.cookies.set(renamed, value, domain="app.example.com")


async def assert_customer_stays_in_the_portal(idp: FakeIdP, app: FastAPI) -> None:
    """Sign a customer in to the portal, then rename the cookies of the portal."""
    async with open_browser(app) as c:
        await sign_in(idp, c, "/portal")
        assert (await c.get("/portal/me")).status_code == 200
        rename_portal_cookies(c)
        assert (await c.get("/me")).status_code == 401


async def test_customer_cannot_use_the_main_application(
    idp: FakeIdP, provider: Provider, portal: FastAPI, mount_portal: MountPortal
) -> None:
    """A customer who renames the cookies of the portal is not a user of the main application."""
    app = make_app(provider)
    mount_portal(app, portal, None)
    await assert_customer_stays_in_the_portal(idp, app)


async def test_customer_cannot_use_the_main_application_with_an_idle_timeout(
    idp: FakeIdP, provider: Provider, portal: FastAPI, mount_portal: MountPortal
) -> None:
    """The idle timeout of the main application does not sign the customer out of the portal.

    The renamed activity cookie of the portal also does not help the customer.
    """
    app = make_app(provider, idle_timeout=900)
    mount_portal(app, portal, 900)
    await assert_customer_stays_in_the_portal(idp, app)


async def test_portal_does_not_use_the_max_age_of_the_main_application(
    clock: Clock, idp: FakeIdP, provider: Provider, portal: FastAPI, mount_portal: MountPortal
) -> None:
    """A customer stays signed in to the portal after the `max_age` of the main application."""
    app = make_app(provider, max_age=600)
    mount_portal(app, portal, None)
    async with open_browser(app) as c:
        await sign_in(idp, c, "/portal")
        clock.advance(601)
        assert (await c.get("/portal/me")).status_code == 200


async def test_idle_timeout_of_the_portal_removes_the_values_of_its_session(
    clock: Clock, idp: FakeIdP, provider: Provider, portal: FastAPI
) -> None:
    """A mounted fastgate session checks its own idle timeout before its routes run."""

    @portal.post("/cart")
    async def add_to_cart(request: Request) -> None:
        request.session["cart"] = ["book"]

    @portal.get("/cart")
    async def cart(request: Request) -> list[str]:
        items: list[str] = request.session.get("cart", [])
        return items

    app = make_app(provider)
    add_fastgate_session(app, portal, 600)
    async with open_browser(app) as c:
        await sign_in(idp, c, "/portal")
        await c.post("/portal/cart")
        assert (await c.get("/portal/cart")).json() == ["book"]
        clock.advance(601)
        assert (await c.get("/portal/cart")).json() == []


async def test_service_without_routes_accepts_its_users_after_it_mounts_a_portal(
    idp: FakeIdP, provider: Provider, portal: FastAPI, mount_portal: MountPortal
) -> None:
    """The service only reads the cookie, so the portal does not change its users."""
    service = FastAPI()
    add_session_middleware(service, secret_key=SECRET_KEY)
    add_me_route(service)
    mount_portal(service, portal, None)
    async with open_browser(make_app(provider)) as staff:
        await sign_in(idp, staff, "")
        async with open_browser(service, cookies=staff.cookies) as c:
            assert (await c.get("/me")).status_code == 200


@pytest.mark.parametrize("behind_cors", [False, True])
async def test_mounted_application_without_a_session_shares_the_main_one(
    behind_cors: bool, idp: FakeIdP, provider: Provider, portal: FastAPI
) -> None:
    """A sign-in at the mounted application also counts in the main one."""
    app = make_app(provider)
    mounted = CORSMiddleware(portal, allow_origins=[]) if behind_cors else portal
    app.mount("/portal", mounted)
    async with open_browser(app) as c:
        await sign_in(idp, c, "/portal")
        assert (await c.get("/me")).status_code == 200
        assert (await c.get("/portal/me")).status_code == 200


class Loop:
    """A middleware that keeps itself as the application that it wraps."""

    def __init__(self) -> None:
        """Wrap itself."""
        self.app = self

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Answer nothing. No test sends a request here."""


async def test_search_ends_for_a_middleware_that_wraps_itself(
    idp: FakeIdP, provider: Provider
) -> None:
    """The search for the clients does not loop forever."""
    app = make_app(provider)
    app.mount("/loop", Loop())
    async with open_browser(app) as c:
        await sign_in(idp, c, "")
        assert (await c.get("/me")).status_code == 200


async def test_portal_mounted_before_the_routes_does_not_end_the_search(
    idp: FakeIdP, provider: Provider, portal: FastAPI, mount_portal: MountPortal
) -> None:
    """The main application finds its client also in the routes after the portal."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    mount_portal(app, portal, None)
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)
    await assert_customer_stays_in_the_portal(idp, app)


async def test_mounted_session_without_routes_uses_the_clients_of_the_outer_application(
    idp: FakeIdP, provider: Provider, make_config: Callable[..., ProviderConfig]
) -> None:
    """A panel with its own session does not accept the user of a different client."""
    panel = FastAPI()
    panel.add_middleware(
        SessionMiddleware,
        secret_key=SECRET_KEY,
        session_cookie="__Host-fastgate_session",
        https_only=True,
    )
    add_me_route(panel)
    app = make_app(provider)
    app.mount("/panel", panel)
    config = make_config(client_id="other-client")
    service = make_app(Provider(config, transport=httpx2.MockTransport(idp.handle)))
    async with open_browser(app) as c:
        await sign_in(idp, c, "")
        assert (await c.get("/panel/me")).status_code == 200
    async with open_browser(service) as other:
        await sign_in(idp, other, "")
        async with open_browser(app, cookies=other.cookies) as c:
            assert (await c.get("/panel/me")).status_code == 401


def gzip_function(app: ASGIApp) -> ASGIApp:
    """Return a middleware from a function, which `add_middleware` also accepts."""
    return GZipMiddleware(app)


@pytest.mark.parametrize("middleware", [GZipMiddleware, gzip_function], ids=["class", "function"])
async def test_mounted_application_with_another_middleware_shares_the_main_session(
    middleware: Callable[..., ASGIApp], idp: FakeIdP, provider: Provider, portal: FastAPI
) -> None:
    """A middleware that is not a session does not give the application one of its own."""
    app = make_app(provider)
    portal.add_middleware(middleware)
    app.mount("/portal", portal)
    async with open_browser(app) as c:
        await sign_in(idp, c, "/portal")
        assert (await c.get("/me")).status_code == 200
