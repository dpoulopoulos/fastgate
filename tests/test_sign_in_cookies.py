"""Tests for the cookies that hold the values of the sign-ins in progress."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import httpx2
import pytest
from conftest import SECRET_KEY, FakeIdP, SignIn, add_me_route, make_app, open_browser
from fastapi import APIRouter, FastAPI, Request
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Mount
from starlette.types import ASGIApp, Receive, Scope, Send

from fastgate import Provider, ProviderConfig, add_session_middleware, create_router

pytestmark = pytest.mark.anyio

PREFIX = "__Host-fastgate_sign_in_"
MakeConfig = Callable[..., ProviderConfig]
NewApp = Callable[[], FastAPI]
LateResponse = Callable[[], Awaitable[httpx2.Response]]
StartRequest = Callable[[str, str], Awaitable[LateResponse]]


class SlowIdP:
    """A provider that keeps one request until the test lets it answer.

    Attributes:
        held_url: The URL that waits. Only the next request to it waits.
        started: Set when that request arrived.
        release: The test sets this to let the provider answer.
    """

    def __init__(self, idp: FakeIdP) -> None:
        """Make a provider that keeps no request."""
        self.idp = idp
        self.held_url: str | None = None
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Answer as the fake provider does, but late for one request."""
        if str(request.url) == self.held_url:
            self.held_url = None
            self.started.set()
            await self.release.wait()
        return self.idp.handle(request)


@pytest.fixture
def slow_idp(idp: FakeIdP) -> SlowIdP:
    """Return the slow provider of the application."""
    return SlowIdP(idp)


@pytest.fixture
def new_provider(slow_idp: SlowIdP, make_config: MakeConfig) -> Callable[[], Provider]:
    """Return a function that makes a provider with no metadata, as at the start of a process."""
    return lambda: Provider(make_config(), transport=httpx2.MockTransport(slow_idp.handle))


@pytest.fixture(params=[None, 900], ids=["no idle timeout", "idle timeout"])
def idle_timeout(request: pytest.FixtureRequest) -> int | None:
    """Return the idle timeout of the application. Each test runs with and without one."""
    timeout: int | None = request.param
    return timeout


@pytest.fixture
def new_app(new_provider: Callable[[], Provider], idle_timeout: int | None) -> NewApp:
    """Return a function that makes the application, connected to the slow provider."""
    return lambda: make_app(new_provider(), idle_timeout=idle_timeout)


@pytest.fixture
def app(new_app: NewApp) -> FastAPI:
    """Return the application of the first process."""
    return new_app()


@pytest.fixture
async def second_process(
    new_app: NewApp, browser: httpx2.AsyncClient
) -> AsyncIterator[httpx2.AsyncClient]:
    """Return a client for a second process of the application, in the same browser.

    The process has no metadata yet, so its first sign-in waits for the provider.
    """
    async with open_browser(new_app()) as client:
        client.cookies.jar = browser.cookies.jar
        yield client


@pytest.fixture
async def start_request(
    slow_idp: SlowIdP, second_process: httpx2.AsyncClient
) -> AsyncIterator[StartRequest]:
    """Return a function that starts a request which waits for a URL of the provider.

    That function returns a second one, which lets the provider answer, and
    waits until the browser has the response.
    """
    requests: list[asyncio.Task[httpx2.Response]] = []

    async def _start_request(url: str, held_url: str) -> LateResponse:
        slow_idp.held_url = held_url
        request = asyncio.create_task(second_process.get(url))
        requests.append(request)
        await asyncio.wait_for(slow_idp.started.wait(), timeout=5)

        async def _late_response() -> httpx2.Response:
            slow_idp.release.set()
            return await request

        return _late_response

    yield _start_request
    slow_idp.release.set()
    await asyncio.gather(*requests)


@pytest.fixture
def start_slow_login(idp: FakeIdP, start_request: StartRequest) -> Callable[[], Awaitable[object]]:
    """Return a function that starts a sign-in which waits for the metadata."""
    return lambda: start_request("/auth/login", idp.discovery_url)


async def test_late_login_does_not_undo_a_sign_out(
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    start_slow_login: Callable[[], Awaitable[LateResponse]],
) -> None:
    """A user who signs out while the sign-in route waits stays signed out."""
    await browser.get(await sign_in())
    late_login = await start_slow_login()
    await browser.post("/auth/logout")
    assert (await late_login()).status_code == 302
    assert (await browser.get("/me")).status_code == 401


async def test_late_login_does_not_bring_the_previous_user_back(
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    start_slow_login: Callable[[], Awaitable[LateResponse]],
) -> None:
    """A different user who signs in while the sign-in route waits stays signed in."""
    await browser.get(await sign_in())
    late_login = await start_slow_login()
    await browser.post("/auth/logout")
    idp.claims.update(sub="user-2", name="Grace Hopper")
    await browser.get(await sign_in())
    assert (await late_login()).status_code == 302
    assert (await browser.get("/me")).json()["id"] == "user-2"


async def test_late_login_does_not_undo_the_sign_in_of_another_tab(
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    start_slow_login: Callable[[], Awaitable[LateResponse]],
) -> None:
    """A user who signs in from another tab while the sign-in route waits stays signed in."""
    callback_url = await sign_in()
    late_login = await start_slow_login()
    assert (await browser.get(callback_url)).status_code == 303
    assert (await late_login()).status_code == 302
    assert (await browser.get("/me")).status_code == 200


async def test_sign_ins_that_start_at_the_same_moment_all_finish(
    idp: FakeIdP, app: FastAPI, browser: httpx2.AsyncClient
) -> None:
    """Three tabs send their requests before the first answer arrives."""
    logins = []
    for _ in range(3):
        # Each tab sends the cookies of the start, which are none.
        async with open_browser(app) as tab:
            logins.append(await tab.get("/auth/login"))
    for login in logins:
        browser.cookies.update(login.cookies)
    for login in logins:
        assert (await browser.get(idp.authorize(login.headers["location"]))).status_code == 303
    assert (await browser.get("/me")).status_code == 200


async def test_sign_in_that_starts_during_a_callback_can_finish(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, start_request: StartRequest
) -> None:
    """Tab 2 starts a sign-in while the callback of tab 1 waits for the provider."""
    late_callback = await start_request(await sign_in(), idp.token_url)
    second_callback_url = await sign_in()
    assert (await late_callback()).status_code == 303
    assert (await browser.get(second_callback_url)).status_code == 303
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize("signed_in", [False, True], ids=["visitor", "signed in"])
async def test_login_does_not_send_the_session_cookie(
    signed_in: bool, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The answer of the sign-in route sets the cookie of the sign-in, and not the session."""
    if signed_in:
        await browser.get(await sign_in())
    response = await browser.get("/auth/login")
    names = [header.split("=")[0] for header in response.headers.get_list("set-cookie")]
    assert "__Host-fastgate_session" not in names
    assert len([name for name in names if name.startswith(PREFIX)]) == 1
    assert response.headers["vary"] == "Cookie"


@pytest.mark.parametrize("idle_timeout", [None], indirect=True)
async def test_sign_in_cookie_and_its_deletion_have_safe_attributes(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A browser accepts the `__Host-` prefix only with `Secure`, `Path=/`, and no `Domain`."""
    saved = (await browser.get("/auth/login")).headers["set-cookie"]
    deleted = (await browser.post("/auth/logout")).headers["set-cookie"]
    for header in (saved, deleted):
        assert header.startswith(PREFIX)
        attributes = {part.strip().lower() for part in header.split(";")[1:]}
        assert {"path=/", "httponly", "secure", "samesite=lax"} <= attributes
        assert "domain" not in header.lower()


async def test_sign_in_cookie_follows_the_name_and_https_only(provider: Provider) -> None:
    """On plain HTTP, the cookie has no prefix and no `Secure` flag."""
    async with open_browser(make_app(provider, cookie_name="shop", https_only=False)) as c:
        header = (await c.get("/auth/login")).headers["set-cookie"]
    assert header.startswith("shop_sign_in_")
    assert "secure" not in header.lower()


async def test_browser_keeps_at_most_five_sign_ins(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The sixth sign-in deletes the cookie of the oldest one."""
    callback_urls = [await sign_in() for _ in range(6)]
    assert len([name for name in browser.cookies if name.startswith(PREFIX)]) == 5
    assert (await browser.get(callback_urls[0])).status_code == 400
    assert (await browser.get(callback_urls[1])).status_code == 303
    assert (await browser.get(callback_urls[5])).status_code == 303


async def test_logout_deletes_the_cookies_of_all_the_sign_ins(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """After a sign-out, no callback URL from before it signs the user in."""
    await browser.get(await sign_in())
    callback_urls = [await sign_in(), await sign_in()]
    await browser.post("/auth/logout")
    assert not browser.cookies
    for url in callback_urls:
        assert (await browser.get(url)).status_code == 400
    assert (await browser.get("/me")).status_code == 401


async def test_failed_callback_deletes_only_its_own_sign_in(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The values of a callback that fails are not good for a second try."""
    failed, other = await sign_in(), await sign_in()
    idp.claims["aud"] = "another-client"
    assert (await browser.get(failed)).status_code == 400
    assert len([name for name in browser.cookies if name.startswith(PREFIX)]) == 1
    idp.claims.clear()
    assert (await browser.get(other)).status_code == 303


@pytest.mark.parametrize("state", ["a%3Bb", "a%0D%0Ab", "%C3%A9", "..%2F", "a_b", ""])
async def test_state_of_the_url_does_not_get_into_a_cookie_name(
    state: str, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A forged `state` with special characters is rejected, and the answer sets no cookie."""
    await sign_in()
    response = await browser.get(f"/auth/callback?code=code-1&state={state}")
    assert response.status_code == 400
    assert response.json()["detail"]["error"] == "mismatching_state"
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("source", ["another sign-in", "session", "changed"])
async def test_sign_in_cookie_with_a_wrong_value_is_ignored(
    source: str, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A cookie counts only with its own signature, and only for its own `state`."""
    await browser.get(await sign_in())
    other_url = await sign_in()
    ((other_name, other_value),) = (
        item for item in browser.cookies.items() if item[0].startswith(PREFIX)
    )
    session = browser.cookies["__Host-fastgate_session"]
    callback_url = await sign_in()
    (name,) = (n for n in browser.cookies if n.startswith(PREFIX) and n != other_name)
    value = {
        "another sign-in": other_value,
        "session": session,
        "changed": f"x{browser.cookies[name]}",
    }[source]
    browser.cookies.delete(name)
    browser.cookies.set(name, value, domain="app.example.com")
    if source == "another sign-in":
        browser.cookies.delete(other_name)
        callback_url = other_url
    assert (await browser.get(callback_url)).status_code == 400


def add_starlette_session(app: FastAPI, provider: Provider, **options: Any) -> None:
    """Add the session middleware of Starlette, the fastgate routes, and `/me`."""
    app.add_middleware(
        SessionMiddleware, **{"secret_key": SECRET_KEY, "https_only": True, **options}
    )
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)


class TestSessionOfStarlette:
    """The application uses the `SessionMiddleware` of Starlette, and not the one of fastgate."""

    PREFIX = "session_sign_in_"

    @pytest.fixture
    def new_app(self, new_provider: Callable[[], Provider]) -> NewApp:
        """Return a function that makes the application, connected to the slow provider."""

        def _new_app() -> FastAPI:
            app = FastAPI()
            add_starlette_session(app, new_provider())
            # The application can add a middleware before and after the session.
            app.add_middleware(GZipMiddleware)
            return app

        return _new_app

    async def test_late_login_does_not_undo_a_sign_out(
        self,
        browser: httpx2.AsyncClient,
        sign_in: SignIn,
        start_slow_login: Callable[[], Awaitable[LateResponse]],
    ) -> None:
        """A user who signs out while the sign-in route waits stays signed out."""
        await browser.get(await sign_in())
        assert (await browser.get("/me")).status_code == 200
        late_login = await start_slow_login()
        await browser.post("/auth/logout")
        assert (await browser.get("/me")).status_code == 401
        assert (await late_login()).status_code == 302
        assert (await browser.get("/me")).status_code == 401

    async def test_late_login_does_not_bring_the_previous_user_back(
        self,
        idp: FakeIdP,
        browser: httpx2.AsyncClient,
        sign_in: SignIn,
        start_slow_login: Callable[[], Awaitable[LateResponse]],
    ) -> None:
        """A different user who signs in while the sign-in route waits stays signed in."""
        await browser.get(await sign_in())
        late_login = await start_slow_login()
        await browser.post("/auth/logout")
        idp.claims.update(sub="user-2", name="Grace Hopper")
        await browser.get(await sign_in())
        response = await late_login()
        assert (await browser.get("/me")).json()["id"] == "user-2"
        # The late sign-in is also good, because its values are in its own cookie.
        callback_url = idp.authorize(response.headers["location"])
        assert (await browser.get(callback_url)).status_code == 303

    async def test_logout_cancels_the_sign_ins_in_progress(
        self, browser: httpx2.AsyncClient, sign_in: SignIn
    ) -> None:
        """After a sign-out, no callback URL from before it signs the user in."""
        callback_urls = [await sign_in(), await sign_in()]
        assert len([name for name in browser.cookies if name.startswith(self.PREFIX)]) == 2
        await browser.post("/auth/logout")
        assert not browser.cookies
        for url in callback_urls:
            assert (await browser.get(url)).status_code == 400

    async def test_failed_callback_deletes_only_its_own_sign_in(
        self, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
    ) -> None:
        """The answer of a failed callback also deletes the cookie of its sign-in."""
        failed, other = await sign_in(), await sign_in()
        forged = await browser.get("/auth/callback?code=code-1&state=forged")
        assert "CSRF" in forged.json()["detail"]["error_description"]
        idp.claims["aud"] = "another-client"
        assert (await browser.get(failed)).status_code == 400
        assert len([name for name in browser.cookies if name.startswith(self.PREFIX)]) == 1
        idp.claims.clear()
        assert (await browser.get(other)).status_code == 303

    @pytest.mark.parametrize("source", ["another sign-in", "session", "changed"])
    async def test_cookie_with_a_wrong_value_is_ignored(
        self, source: str, browser: httpx2.AsyncClient, sign_in: SignIn
    ) -> None:
        """A cookie counts only with its own signature, and only for its own `state`."""
        await browser.get(await sign_in())
        session = browser.cookies["session"]
        other_url = await sign_in()
        ((other_name, other_value),) = (
            item for item in browser.cookies.items() if item[0].startswith(self.PREFIX)
        )
        callback_url = await sign_in()
        (name,) = (n for n in browser.cookies if n.startswith(self.PREFIX) and n != other_name)
        value = {
            "another sign-in": other_value,
            "session": session,
            "changed": f"x{browser.cookies[name]}",
        }[source]
        browser.cookies.delete(name)
        browser.cookies.set(name, value, domain="app.example.com")
        if source == "another sign-in":
            browser.cookies.delete(other_name)
            callback_url = other_url
        assert (await browser.get(callback_url)).status_code == 400

    @pytest.mark.parametrize(
        ("options", "name", "attributes"),
        [
            ({"https_only": False}, "session", {"path=/", "httponly", "samesite=lax"}),
            (
                {"session_cookie": "__Host-shop", "same_site": "none"},
                "__Host-shop",
                {"path=/", "httponly", "samesite=none", "secure"},
            ),
            (
                {"path": "/auth", "domain": "example.com"},
                "session",
                {"path=/auth", "httponly", "samesite=lax", "secure", "domain=example.com"},
            ),
        ],
        ids=["plain HTTP", "host prefix", "path and domain"],
    )
    async def test_cookie_has_the_attributes_of_the_session_cookie(
        self, options: dict[str, Any], name: str, attributes: set[str], provider: Provider
    ) -> None:
        """The values have the same protection as in the session, but for 10 minutes only."""
        app = FastAPI()
        add_starlette_session(app, provider, **options)
        async with open_browser(app) as c:
            saved = await c.get("/auth/login")
            sent = saved.headers["set-cookie"].split("=")[0]
            value = saved.cookies[sent]
            deleted = await c.post("/auth/logout", headers={"cookie": f"{sent}={value}"})
        assert sent.startswith(f"{name}_sign_in_")
        assert saved.headers["vary"] == "Cookie"
        for response, lifetime in (
            (saved, "max-age=600"),
            (deleted, "expires=thu, 01 jan 1970 00:00:00 gmt"),
        ):
            (header,) = (
                h for h in response.headers.get_list("set-cookie") if h.startswith(f"{sent}=")
            )
            parts = {part.strip().lower() for part in header.split(";")[1:]}
            assert parts == attributes | {lifetime}

    async def test_sign_in_removes_the_values_that_an_earlier_version_left(
        self, app: FastAPI, browser: httpx2.AsyncClient, sign_in: SignIn
    ) -> None:
        """Nothing else removes the sign-in values that are still in the session."""

        @app.get("/keys")
        async def keys(request: Request) -> list[str]:
            return list(request.session)

        @app.post("/old-login")
        async def old_login(request: Request) -> None:
            request.session["_state_oidc_name_state"] = {"data": {}, "exp": 0}

        await browser.post("/old-login")
        await browser.get(await sign_in())
        assert (await browser.get("/keys")).json() == ["_fastgate_user"]


def session_around_the_application(provider: Provider) -> ASGIApp:
    """Return an application inside the session middleware of Starlette."""
    app = FastAPI()
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)
    return SessionMiddleware(app, secret_key=SECRET_KEY, https_only=True)


def session_of_a_mount(provider: Provider) -> ASGIApp:
    """Return an application with the session of fastgate, and a mount with another session."""
    router = APIRouter()
    router.include_router(create_router(provider), prefix="/auth")
    add_me_route(router)
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    session = Middleware(SessionMiddleware, secret_key=SECRET_KEY, https_only=True)
    app.router.routes.append(Mount("/", app=router, middleware=[session]))
    return app


@pytest.mark.parametrize("make", [session_around_the_application, session_of_a_mount])
async def test_session_that_fastgate_cannot_find_keeps_the_sign_in_values(
    make: Callable[[Provider], ASGIApp], idp: FakeIdP, provider: Provider
) -> None:
    """Without the key and the attributes of the session cookie, the values stay in the session."""
    async with open_browser(make(provider)) as c:
        first = idp.authorize((await c.get("/auth/login")).headers["location"])
        second = idp.authorize((await c.get("/auth/login")).headers["location"])
        assert list(c.cookies) == ["session"]
        forged = await c.get("/auth/callback?code=code-1&state=forged")
        assert "CSRF" in forged.json()["detail"]["error_description"]
        assert (await c.get(first)).status_code == 303
        assert (await c.get("/me")).status_code == 200
        await c.post("/auth/logout")
        assert (await c.get(second)).status_code == 400
        assert (await c.get("/me")).status_code == 401


async def test_mounted_session_of_starlette_does_not_use_the_cookies_of_the_outer_application(
    idp: FakeIdP, provider: Provider, make_config: MakeConfig
) -> None:
    """A sign-out from a panel with its own session keeps the sign-ins of the outer one."""
    config = make_config(
        client_id="panel", redirect_uri="https://app.example.com/panel/auth/callback"
    )
    panel = FastAPI()
    add_starlette_session(panel, Provider(config, transport=httpx2.MockTransport(idp.handle)))
    app = make_app(provider)
    app.mount("/panel", panel)
    async with open_browser(app) as c:
        outer = idp.authorize((await c.get("/auth/login")).headers["location"])
        inner = idp.authorize((await c.get("/panel/auth/login")).headers["location"])
        assert len([name for name in c.cookies if name.startswith(PREFIX)]) == 1
        assert (await c.get(inner)).status_code == 303
        assert (await c.get("/panel/me")).status_code == 200
        await c.post("/panel/auth/logout")
        assert (await c.get(outer)).status_code == 303
        assert (await c.get("/me")).status_code == 200


async def test_sign_in_cookie_of_an_old_secret_key_does_not_hide_the_new_ones(
    provider: Provider, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """After a change of the secret key, a browser with an old cookie can still sign in."""
    old = FastAPI()
    add_session_middleware(old, secret_key=f"old-{SECRET_KEY}")
    old.include_router(create_router(provider), prefix="/auth")
    async with open_browser(old) as before_the_change:
        before_the_change.cookies.jar = browser.cookies.jar
        await before_the_change.get("/auth/login")
    (old_name,) = browser.cookies
    callback = await browser.get(await sign_in())
    # The case needs the old cookie first, as a browser sends it.
    assert callback.request.headers["cookie"].startswith(f"{old_name}=")
    assert callback.status_code == 303
    assert (await browser.get("/me")).status_code == 200


class SessionWithoutSigner(SessionMiddleware):
    """A subclass that keeps the session at the server, so it signs no cookie."""

    def __init__(self, app: ASGIApp) -> None:
        """Start with an empty session."""
        self.app = app
        self.session: dict[str, Any] = {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Give the session to the application."""
        scope["session"] = self.session
        await self.app(scope, receive, send)


async def test_sign_in_works_with_a_session_middleware_that_has_no_signer(
    idp: FakeIdP, new_provider: Callable[[], Provider]
) -> None:
    """There is no key for a cookie, so the values of the sign-in stay in the session."""
    app = FastAPI()
    app.add_middleware(SessionWithoutSigner)
    app.include_router(create_router(new_provider()), prefix="/auth")
    add_me_route(app)
    async with open_browser(app) as browser:
        location = (await browser.get("/auth/login")).headers["location"]
        assert (await browser.get(idp.authorize(location))).status_code == 303
        assert (await browser.get("/me")).status_code == 200


async def test_own_values_in_the_session_are_no_sign_in_values(
    new_provider: Callable[[], Provider],
) -> None:
    """The sign-ins are in the session here, because fastgate cannot find this middleware."""
    app = FastAPI()
    app.include_router(create_router(new_provider()), prefix="/auth")

    @app.get("/theme")
    async def set_theme(request: Request) -> None:
        request.session["theme"] = "dark"

    async with open_browser(SessionMiddleware(app, secret_key=SECRET_KEY)) as browser:
        await browser.get("/theme")
        response = await browser.get("/auth/callback?code=code-1&state=forged")
    description = response.json()["detail"]["error_description"]
    assert description.startswith("This browser sent no values of a sign-in in progress.")


async def test_name_of_the_sign_in_cookie_is_the_one_of_the_documentation(
    browser: httpx2.AsyncClient,
) -> None:
    """The name has the `state`, and nothing else after the prefix."""
    response = await browser.get("/auth/login")
    state = httpx2.URL(response.headers["location"]).params["state"]
    assert list(response.cookies) == [PREFIX + state]
