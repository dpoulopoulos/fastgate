"""Tests for the session cookie defaults."""

import secrets
from collections.abc import Awaitable, Callable
from datetime import timedelta

import httpx2
import pytest
from conftest import SECRET_KEY, FakeIdP, SignIn, make_app, open_browser
from fastapi import FastAPI, Request
from pydantic import SecretBytes, SecretStr
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from fastgate import Provider, add_session_middleware

pytestmark = pytest.mark.anyio

SetCookieOf = Callable[[FastAPI], Awaitable[str]]


async def test_session_cookie_has_safe_defaults(set_cookie_of: SetCookieOf) -> None:
    """The cookie is `HttpOnly`, `Secure`, and `SameSite=Lax`."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    cookie = await set_cookie_of(app)
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie


async def test_session_cookie_lives_for_eight_hours_by_default(set_cookie_of: SetCookieOf) -> None:
    """The cookie lifetime is the session lifetime."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    assert "max-age=28800" in await set_cookie_of(app)


async def test_session_cookie_has_its_own_name(set_cookie_of: SetCookieOf) -> None:
    """The cookie has the name that the documentation gives, with the `__Host-` prefix."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    # `set_cookie_of` returns the header in lower case.
    assert (await set_cookie_of(app)).startswith("__host-fastgate_session=")


async def test_session_cookie_without_secure_flag_has_no_prefix(set_cookie_of: SetCookieOf) -> None:
    """A browser refuses a `__Host-` cookie that is not `Secure`, so plain HTTP has no prefix."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, https_only=False)
    assert (await set_cookie_of(app)).startswith("fastgate_session=")


async def test_secure_flag_can_be_off_for_local_development(set_cookie_of: SetCookieOf) -> None:
    """A local application on plain HTTP can turn the `Secure` flag off."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, https_only=False)
    assert "secure" not in await set_cookie_of(app)


async def test_cookie_lifetime_can_be_shorter(set_cookie_of: SetCookieOf) -> None:
    """The application can make the cookie live for a shorter time."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, max_age=900)
    assert "max-age=900" in await set_cookie_of(app)


async def test_request_after_sign_in_does_not_renew_the_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The cookie lifetime starts at sign-in, and a later request does not make it longer."""
    assert "set-cookie" in (await browser.get(await sign_in())).headers
    response = await browser.get("/me")
    assert response.status_code == 200
    assert "set-cookie" not in response.headers


async def test_answer_that_reads_the_session_varies_on_the_cookie(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A shared cache must not give the answer for one user to another person.

    Without an idle timeout, only Starlette adds the header.
    """
    response = await browser.get("/me")
    assert response.status_code == 401
    assert response.headers["vary"] == "Cookie"
    await browser.get(await sign_in())
    response = await browser.get("/me")
    assert response.status_code == 200
    assert response.headers["vary"] == "Cookie"


async def test_cookie_of_another_subdomain_does_not_replace_the_session(
    browser: httpx2.AsyncClient,
    other_browser: httpx2.AsyncClient,
    idp: FakeIdP,
) -> None:
    """A different subdomain cannot set the `__Host-` name of the session cookie."""
    response = await browser.get("/auth/login")
    await browser.get(idp.authorize(response.headers["location"]))
    idp.claims = {"sub": "attacker"}
    idp.userinfo = {"sub": "attacker"}
    response = await other_browser.get("/auth/login")
    await other_browser.get(idp.authorize(response.headers["location"]))
    ((name, value),) = browser.cookies.items()
    (attacker_value,) = other_browser.cookies.values()

    # A browser sends the older cookie first, and Starlette keeps the last value of a name. The
    # test writes the header, because the client of the tests uses a different order.
    browser.cookies.clear()
    cookies = f"{name}={value}; fastgate_session={attacker_value}"
    response = await browser.get("/me", headers={"cookie": cookies})

    assert response.json()["id"] == "user-1"


# Two bytes that are white space for Python, and not for a browser.
@pytest.mark.parametrize("space", [b"\xa0", b"\x85"], ids=["0xA0", "0x85"])
@pytest.mark.parametrize("idle_timeout", [None, 900], ids=["no idle timeout", "idle timeout"])
@pytest.mark.parametrize("place", ["before the name", "after the name"])
async def test_disguised_cookie_does_not_replace_the_session(
    provider: Provider, idp: FakeIdP, idle_timeout: int | None, space: bytes, place: str
) -> None:
    """A different subdomain can set a name that only looks like `__Host-` to Starlette."""
    app = make_app(provider, idle_timeout=idle_timeout)

    async def cookies_of(user: str) -> list[bytes]:
        idp.claims = idp.userinfo = {"sub": user}
        async with open_browser(app) as client:
            response = await client.get("/auth/login")
            await client.get(idp.authorize(response.headers["location"]))
            return [f"{name}={value}".encode() for name, value in client.cookies.items()]

    user = await cookies_of("user-1")
    attacker = [
        space + cookie if place == "before the name" else cookie.replace(b"=", space + b"=", 1)
        for cookie in await cookies_of("attacker")
    ]
    assert len(user) == len(attacker) == (1 if idle_timeout is None else 2)

    async with open_browser(app) as client:
        response = await client.get("/me", headers={b"cookie": b"; ".join(user + attacker)})
        assert response.json()["id"] == "user-1"
        client.cookies.clear()
        response = await client.get("/me", headers={b"cookie": b"; ".join(attacker)})
        assert response.status_code == 401


async def test_disguised_cookie_does_not_remove_the_other_cookies() -> None:
    """The application still gets each cookie with a normal name."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)

    @app.get("/cookies")
    async def cookies(request: Request) -> dict[str, str]:
        return request.cookies

    async with open_browser(app) as client:
        header = b"a=1; \xa0__Host-fastgate_session=x;b=\xa02=3; c"
        response = await client.get("/cookies", headers={b"cookie": header})
    assert response.json() == {"a": "1", "b": "2=3", "": "c"}


@pytest.mark.parametrize(
    "secret_key",
    ["", " ", "x", "<a-long-random-text>", "a-long-random-text", "k" * 31],
)
def test_weak_secret_key_is_rejected(secret_key: str) -> None:
    """With a key that is easy to find, anybody can forge a session."""
    with pytest.raises(ValueError, match="secret_key must have 32 or more characters"):
        add_session_middleware(FastAPI(), secret_key=secret_key)


def test_weak_secret_key_error_shows_how_to_make_a_key() -> None:
    """The message gives the command, and it does not show the key."""
    with pytest.raises(ValueError, match="secrets.token_urlsafe") as error:
        add_session_middleware(FastAPI(), secret_key="my-short-key")
    assert "my-short-key" not in str(error.value)


def test_secret_key_of_the_minimum_length_is_accepted() -> None:
    """A key of 32 characters is long enough."""
    add_session_middleware(FastAPI(), secret_key="k" * 32)


def test_secret_key_from_the_documented_command_is_accepted() -> None:
    """The command in the documentation makes a key that fastgate accepts."""
    add_session_middleware(FastAPI(), secret_key=secrets.token_urlsafe(32))


@pytest.mark.parametrize(
    "secret_key",
    [SecretStr("k" * 40), SecretStr("short"), SecretBytes(b"k" * 40), b"k" * 40],
    ids=["SecretStr", "short SecretStr", "SecretBytes", "bytes"],
)
def test_secret_key_that_is_not_a_str_is_rejected(secret_key: object) -> None:
    """Starlette signs with `str(secret_key)`, which is `**********` for a `SecretStr`."""
    with pytest.raises(TypeError, match="secret_key must be a str, not"):
        add_session_middleware(FastAPI(), secret_key=secret_key)  # type: ignore[arg-type]


def test_secret_key_type_error_does_not_show_the_key() -> None:
    """A `bytes` key shows its content in `str()`, so the message must not contain it."""
    with pytest.raises(TypeError, match="get_secret_value") as error:
        add_session_middleware(FastAPI(), secret_key=b"my-private-key" * 3)  # type: ignore[arg-type]
    assert "my-private-key" not in str(error.value)


def test_second_session_middleware_is_rejected() -> None:
    """Starlette has one session for each request, so two middlewares overwrite each other."""
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="app-secret")
    with pytest.raises(RuntimeError, match="already has a SessionMiddleware"):
        add_session_middleware(app, secret_key=SECRET_KEY)


def test_session_middleware_cannot_be_added_twice() -> None:
    """A second call is the same mistake as a second middleware."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    with pytest.raises(RuntimeError, match="already has a SessionMiddleware"):
        add_session_middleware(app, secret_key=SECRET_KEY)


def test_another_middleware_is_not_a_problem() -> None:
    """Only a second session middleware is refused."""
    app = FastAPI()
    app.add_middleware(GZipMiddleware)
    add_session_middleware(app, secret_key=SECRET_KEY)


async def test_middleware_that_is_a_function_is_not_a_problem() -> None:
    """Starlette also takes a function that returns the middleware."""

    def pass_through(app: ASGIApp) -> ASGIApp:
        async def middleware(scope: Scope, receive: Receive, send: Send) -> None:
            await app(scope, receive, send)

        return middleware

    app = FastAPI()
    app.add_middleware(pass_through)
    add_session_middleware(app, secret_key=SECRET_KEY)

    @app.get("/")
    async def home() -> str:
        return "home"

    async with open_browser(app) as browser:
        assert (await browser.get("/")).status_code == 200


OPTIONS = pytest.mark.parametrize("option", ["max_age", "idle_timeout"])


@OPTIONS
@pytest.mark.parametrize("value", [0, -1])
def test_time_limit_that_is_not_positive_is_rejected(option: str, value: int) -> None:
    """A limit of zero seconds or less ends each session at once, so it is an error."""
    with pytest.raises(ValueError, match=option):
        add_session_middleware(
            FastAPI(),
            secret_key=SECRET_KEY,
            **{option: value},  # type: ignore[arg-type]
        )


@OPTIONS
@pytest.mark.parametrize(
    "value",
    [900.0, 0.5, "900", True, timedelta(minutes=15)],
    ids=["float", "small float", "text", "bool", "timedelta"],
)
def test_time_limit_that_is_not_a_whole_number_is_rejected(option: str, value: object) -> None:
    """A value that fastgate cannot use as seconds is an error, and not a limit that is off."""
    with pytest.raises(TypeError, match=option) as error:
        add_session_middleware(
            FastAPI(),
            secret_key=SECRET_KEY,
            **{option: value},  # type: ignore[arg-type]
        )
    assert "int(" in str(error.value)


def test_max_age_cannot_be_none() -> None:
    """Without `max_age`, the cookie has no end, so the default is the only way to omit it."""
    with pytest.raises(TypeError, match="max_age"):
        add_session_middleware(
            FastAPI(),
            secret_key=SECRET_KEY,
            max_age=None,  # type: ignore[arg-type]
        )


def test_time_limits_that_are_whole_numbers_are_accepted() -> None:
    """Positive whole numbers of seconds are the correct form."""
    add_session_middleware(
        FastAPI(),
        secret_key=SECRET_KEY,
        max_age=int(timedelta(hours=1).total_seconds()),
        idle_timeout=int(timedelta(minutes=15).total_seconds()),
    )
