"""Tests for the idle timeout of the session, with a clock that the tests control."""

import base64
import json
from collections.abc import AsyncIterator, Callable

import httpx2
import pytest
from conftest import SECRET_KEY, Clock, FakeIdP, SignIn, add_me_route, make_app, open_browser
from fastapi import FastAPI, Response
from fastapi.responses import StreamingResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from fastgate import Provider, ProviderConfig, add_session_middleware, create_router

pytestmark = pytest.mark.anyio


IDLE_TIMEOUT = 900
MAX_AGE = 3600


@pytest.fixture
def app(provider: Provider) -> FastAPI:
    """Return the application of the tests with an idle timeout."""
    return make_app(provider, max_age=MAX_AGE, idle_timeout=IDLE_TIMEOUT)


async def test_idle_user_is_signed_out(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A user who makes no request for the idle timeout is signed out."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    assert (await browser.get("/me")).status_code == 401


async def test_user_is_signed_in_until_the_idle_timeout(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Before the idle timeout, the session is valid."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT - 10)
    assert (await browser.get("/me")).status_code == 200


async def test_active_user_stays_signed_in(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Each request starts the idle time again."""
    await browser.get(await sign_in())
    for _ in range(3):
        clock.advance(IDLE_TIMEOUT - 10)
        assert (await browser.get("/me")).status_code == 200


async def test_request_to_a_public_route_is_activity(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A route that does not use `current_user` also starts the idle time again."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT - 10)
    await browser.get("/")
    clock.advance(IDLE_TIMEOUT - 10)
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize(
    ("duration", "status"),
    [(IDLE_TIMEOUT - 10, 200), (IDLE_TIMEOUT + 1, 401)],
    ids=["shorter than the idle timeout", "longer than the idle timeout"],
)
async def test_streamed_answer_is_activity_only_at_its_start(
    duration: int,
    status: int,
    app: FastAPI,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    clock: Clock,
) -> None:
    """The idle time starts with the first part of a streamed answer, not with the last one."""

    async def parts() -> AsyncIterator[str]:
        yield "first"
        clock.advance(duration)
        yield "last"

    @app.get("/stream")
    async def stream() -> StreamingResponse:
        return StreamingResponse(parts())

    await browser.get(await sign_in())
    assert (await browser.get("/stream")).text == "firstlast"
    assert (await browser.get("/me")).status_code == status


async def send_no_headers(scope: Scope, receive: Receive, send: Send) -> None:
    """An ASGI application whose answer has no `headers`, which ASGI permits."""
    await send({"type": "http.response.start", "status": 204})
    await send({"type": "http.response.body", "body": b""})


async def test_response_without_headers_works_for_a_visitor(
    app: FastAPI, browser: httpx2.AsyncClient
) -> None:
    """The idle timeout does not need the response to have headers."""
    app.mount("/raw", send_no_headers)
    assert (await browser.get("/raw/")).status_code == 204


async def test_response_without_headers_is_activity_of_a_signed_in_user(
    app: FastAPI, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The activity cookie also goes out with a response that has no headers."""
    app.mount("/raw", send_no_headers)
    await browser.get(await sign_in())
    response = await browser.get("/raw/")
    assert response.status_code == 204
    assert response.headers["set-cookie"].startswith("__Host-fastgate_activity_")


async def test_active_user_is_signed_out_at_max_age(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Activity does not move the fixed end of the session."""
    await browser.get(await sign_in())
    for _ in range(4):
        clock.advance(IDLE_TIMEOUT - 10)
        assert (await browser.get("/me")).status_code == 200
    clock.advance(IDLE_TIMEOUT - 10)
    assert (await browser.get("/me")).status_code == 401


async def test_request_after_the_idle_timeout_does_not_start_the_session_again(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A session that ended stays ended, also after more requests."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    await browser.get("/")
    assert (await browser.get("/me")).status_code == 401


async def test_new_sign_in_after_the_idle_timeout_works(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A user who was signed out for no activity can sign in again."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    await browser.get(await sign_in())
    assert (await browser.get("/me")).status_code == 200


def activity_cookies(browser: httpx2.AsyncClient) -> dict[str, str]:
    """Return the cookies of the browser that hold the time of the last request."""
    return {
        cookie.name: cookie.value or ""
        for cookie in browser.cookies.jar
        if cookie.name.startswith("__Host-fastgate_activity_")
    }


async def test_answer_to_a_signed_in_user_does_not_send_the_session_again(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Only the time of the last request goes back, so a late answer cannot undo a sign-out."""
    await browser.get(await sign_in())
    clock.advance(60)
    cookies = (await browser.get("/me")).headers.get_list("set-cookie")
    assert len(cookies) == 1
    assert cookies[0].startswith("__Host-fastgate_activity_")


async def test_activity_cookie_has_safe_attributes(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The second cookie is as closed as the session cookie, and lives for the idle timeout."""
    await browser.get(await sign_in())
    cookie = (await browser.get("/me")).headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie
    assert "path=/" in cookie
    assert f"max-age={IDLE_TIMEOUT}" in cookie


async def test_sign_in_works_on_plain_http_without_the_secure_flag(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """With `https_only=False`, a local application on plain HTTP can sign the user in."""
    config = make_config(redirect_uri="http://localhost:8000/auth/callback")
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    app = make_app(provider, idle_timeout=IDLE_TIMEOUT, https_only=False)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://localhost:8000"
    ) as client:
        response = await client.get("/auth/login")
        callback = await client.get(idp.authorize(response.headers["location"]))
        cookies = [cookie.lower() for cookie in callback.headers.get_list("set-cookie")]
        # The session, the time of the last request, and the deletion of the sign-in values.
        assert len(cookies) == 3
        assert not any("secure" in cookie for cookie in cookies)
        assert (await client.get("/me")).status_code == 200


async def test_sign_in_works_when_a_middleware_copies_the_scope(
    idp: FakeIdP, provider: Provider
) -> None:
    """The time of the sign-in reaches fastgate also from a copy of the ASGI scope."""

    class CopyScope:
        def __init__(self, app: ASGIApp) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            await self.app(dict(scope), receive, send)

    app = FastAPI()
    # A middleware that the application adds first runs inside the later ones.
    app.add_middleware(CopyScope)
    add_session_middleware(app, secret_key=SECRET_KEY, idle_timeout=IDLE_TIMEOUT)
    app.include_router(create_router(provider), prefix="/auth")
    add_me_route(app)
    async with open_browser(app) as client:
        response = await client.get("/auth/login")
        await client.get(idp.authorize(response.headers["location"]))
        assert (await client.get("/me")).status_code == 200


async def test_activity_cookie_without_secure_flag_has_no_prefix(
    provider: Provider, idp: FakeIdP
) -> None:
    """On plain HTTP, the two cookies keep the names with no prefix, and the sign-in works."""
    app = make_app(provider, idle_timeout=IDLE_TIMEOUT, https_only=False)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://app.example.com"
    ) as browser:
        response = await browser.get("/auth/login")
        await browser.get(idp.authorize(response.headers["location"]))
        (activity, session) = sorted(cookie.name for cookie in browser.cookies.jar)
    assert activity.startswith("fastgate_activity_")
    assert session == "fastgate_session"


async def test_activity_cookie_holds_no_user(browser: httpx2.AsyncClient, sign_in: SignIn) -> None:
    """The second cookie has only the ID of the session and a time."""
    await browser.get(await sign_in())
    ((name, value),) = activity_cookies(browser).items()
    payload = value.split(".")[0]
    content = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert set(content) == {"sid", "seen"}
    assert name == f"__Host-fastgate_activity_{content['sid']}"


async def test_session_cookie_alone_does_not_sign_the_user_in(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """Without the proof of the last request, the session is not live."""
    await browser.get(await sign_in())
    (name,) = activity_cookies(browser)
    browser.cookies.delete(name)
    assert (await browser.get("/me")).status_code == 401


async def test_changed_activity_cookie_does_not_sign_the_user_in(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A person cannot write a newer time, because the cookie is signed."""
    await browser.get(await sign_in())
    ((name, value),) = activity_cookies(browser).items()
    payload = {"sid": name.removeprefix("__Host-fastgate_activity_"), "seen": 4_000_000_000}
    forged = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    browser.cookies.delete(name)
    browser.cookies.set(name, f"{forged}.{value.split('.')[1]}", domain="app.example.com")
    clock.advance(IDLE_TIMEOUT + 1)
    assert (await browser.get("/me")).status_code == 401


async def test_activity_of_another_session_does_not_count(
    browser: httpx2.AsyncClient, other_browser: httpx2.AsyncClient, idp: FakeIdP, clock: Clock
) -> None:
    """A fresh time from a different sign-in cannot keep an idle session open."""
    response = await browser.get("/auth/login")
    await browser.get(idp.authorize(response.headers["location"]))
    (name,) = activity_cookies(browser)
    clock.advance(IDLE_TIMEOUT + 1)
    response = await other_browser.get("/auth/login")
    await other_browser.get(idp.authorize(response.headers["location"]))
    (fresh_value,) = activity_cookies(other_browser).values()
    browser.cookies.delete(name)
    browser.cookies.set(name, fresh_value, domain="app.example.com")
    assert (await browser.get("/me")).status_code == 401


async def test_session_cookie_is_not_an_activity_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The two cookies have different signatures, so one cannot stand in for the other."""
    await browser.get(await sign_in())
    (name,) = activity_cookies(browser)
    session_value = browser.cookies["__Host-fastgate_session"]
    browser.cookies.delete(name)
    browser.cookies.set(name, session_value, domain="app.example.com")
    assert (await browser.get("/me")).status_code == 401


async def test_sign_out_deletes_the_activity_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """No cookie of the session stays in the browser after a sign-out."""
    await browser.get(await sign_in())
    await browser.post("/auth/logout")
    assert activity_cookies(browser) == {}


async def test_deletion_of_the_cookies_has_the_attributes_of_the_prefix(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A browser ignores a `__Host-` header without `Secure` and `Path=/`, also to delete."""
    await browser.get(await sign_in())
    headers = (await browser.post("/auth/logout")).headers.get_list("set-cookie")
    assert len(headers) == 2
    for header in headers:
        assert header.startswith("__Host-")
        assert "secure" in header.lower()
        assert "path=/;" in header.lower()
        assert "domain=" not in header.lower()


async def test_new_sign_in_deletes_the_activity_cookie_of_the_old_session(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """Each sign-in has its own cookie, and the browser keeps only the newest one."""
    await browser.get(await sign_in())
    (first,) = activity_cookies(browser)
    await browser.get(await sign_in())
    (second,) = activity_cookies(browser)
    assert second != first


async def test_end_of_the_idle_timeout_deletes_the_activity_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The first request deletes the activity cookie, and the first 401 the session cookie."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    await browser.get("/")
    assert activity_cookies(browser) == {}
    assert "__Host-fastgate_session" in browser.cookies
    assert (await browser.get("/me")).status_code == 401
    assert "__Host-fastgate_session" not in browser.cookies


async def test_visitor_who_is_not_signed_in_gets_no_cookie(browser: httpx2.AsyncClient) -> None:
    """The idle timeout does not start a session for a visitor."""
    assert "set-cookie" not in (await browser.get("/")).headers


async def test_answer_with_the_activity_cookie_varies_on_the_cookie(
    app: FastAPI, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A shared cache must not give the activity cookie of one user to other visitors."""

    @app.get("/public")
    async def public(response: Response) -> None:
        # The route does not use the session, so Starlette adds no `Vary` header.
        response.headers["Cache-Control"] = "public, max-age=60"

    await browser.get(await sign_in())
    response = await browser.get("/public")
    assert "set-cookie" in response.headers
    assert response.headers["vary"] == "Cookie"


async def test_deletion_of_the_activity_cookie_varies_on_the_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A shared cache must not delete the cookie of one user for other visitors."""
    await browser.get(await sign_in())
    clock.advance(IDLE_TIMEOUT + 1)
    response = await browser.get("/")
    assert "set-cookie" in response.headers
    assert "Cookie" in response.headers["vary"]


async def test_answer_to_a_visitor_does_not_vary_on_the_cookie(
    browser: httpx2.AsyncClient,
) -> None:
    """A shared cache can still give one answer to all the visitors with no session."""
    assert "vary" not in (await browser.get("/")).headers


async def test_sign_out_still_deletes_the_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The idle timeout does not write the user back at sign-out."""
    await browser.get(await sign_in())
    await browser.post("/auth/logout")
    assert "__Host-fastgate_session" not in browser.cookies
    assert (await browser.get("/me")).status_code == 401


async def test_user_stays_signed_in_after_the_idle_timeout_is_turned_off(
    browser: httpx2.AsyncClient, sign_in: SignIn, provider: Provider
) -> None:
    """The cookies from before the change still work, and the answer sets no cookie."""
    await browser.get(await sign_in())
    app = make_app(provider, max_age=MAX_AGE)
    async with open_browser(app, cookies=browser.cookies) as client:
        response = await client.get("/me")
    assert response.status_code == 200
    assert "set-cookie" not in response.headers
