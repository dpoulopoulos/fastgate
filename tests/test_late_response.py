"""Tests for an answer that arrives after another request changed the session."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable

import httpx2
import pytest
from conftest import Clock, FakeIdP, SignIn, make_app
from fastapi import FastAPI, Request

from fastgate import Provider

pytestmark = pytest.mark.anyio

LateAnswer = Callable[[], Awaitable[None]]
StartSlowRequest = Callable[[], Awaitable[LateAnswer]]

IDLE_TIMEOUT = 900


class SlowRoute:
    """A route that waits, so that a test can do other requests in the meantime.

    Attributes:
        started: Set when a request reached the route.
        release: The test sets this to let the route answer.
    """

    def __init__(self) -> None:
        """Make a route that no request reached."""
        self.started = asyncio.Event()
        self.release = asyncio.Event()


@pytest.fixture
def slow_route() -> SlowRoute:
    """Return the controls of the route `/slow`."""
    return SlowRoute()


@pytest.fixture(params=[None, IDLE_TIMEOUT], ids=["no idle timeout", "idle timeout"])
def idle_timeout(request: pytest.FixtureRequest) -> int | None:
    """Return the idle timeout of the application. Each test runs with and without one."""
    timeout: int | None = request.param
    return timeout


@pytest.fixture
def max_age() -> int:
    """Return the lifetime of the session. A test can change it with a parameter."""
    return 8 * 60 * 60


@pytest.fixture
def app(
    provider: Provider, slow_route: SlowRoute, max_age: int, idle_timeout: int | None
) -> FastAPI:
    """Return an application with a slow route that does not use the session."""
    app = make_app(provider, max_age=max_age, idle_timeout=idle_timeout)

    @app.get("/slow")
    async def slow() -> None:
        slow_route.started.set()
        await slow_route.release.wait()

    @app.post("/cart")
    async def add_to_cart(request: Request) -> None:
        request.session["cart"] = "book"

    @app.get("/cart")
    async def read_cart(request: Request) -> dict[str, str | None]:
        return {"cart": request.session.get("cart")}

    return app


@pytest.fixture
async def start_slow_request(
    browser: httpx2.AsyncClient, slow_route: SlowRoute
) -> AsyncIterator[StartSlowRequest]:
    """Return a function that starts a request to `/slow`.

    That function returns a second one, which lets `/slow` answer, and waits
    until the browser has the answer.
    """
    requests: list[asyncio.Task[httpx2.Response]] = []

    async def _start_slow_request() -> LateAnswer:
        request = asyncio.create_task(browser.get("/slow"))
        requests.append(request)
        await slow_route.started.wait()

        async def _late_answer() -> None:
            slow_route.release.set()
            assert (await request).status_code == 200

        return _late_answer

    yield _start_slow_request
    slow_route.release.set()
    await asyncio.gather(*requests)


@pytest.fixture
async def late_answer(
    browser: httpx2.AsyncClient, sign_in: SignIn, start_slow_request: StartSlowRequest
) -> LateAnswer:
    """Sign the user in and start a request to `/slow`.

    Returns:
        A function that lets `/slow` answer, and waits until the browser has the answer.
    """
    await browser.get(await sign_in())
    return await start_slow_request()


async def test_late_answer_does_not_undo_a_sign_out(
    browser: httpx2.AsyncClient, late_answer: LateAnswer
) -> None:
    """A user who signed out stays signed out."""
    await browser.post("/auth/logout")
    assert (await browser.get("/me")).status_code == 401
    await late_answer()
    assert (await browser.get("/me")).status_code == 401


async def test_late_answer_does_not_bring_the_previous_user_back(
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    late_answer: LateAnswer,
) -> None:
    """After a sign-out and a sign-in of a different user, the new user stays."""
    await browser.post("/auth/logout")
    idp.claims.update(sub="user-2", name="Grace Hopper")
    await browser.get(await sign_in())
    await late_answer()
    response = await browser.get("/me")
    assert response.status_code == 200
    assert response.json()["id"] == "user-2"


async def test_late_answer_does_not_stop_a_new_sign_in(
    browser: httpx2.AsyncClient, sign_in: SignIn, late_answer: LateAnswer
) -> None:
    """The values of a sign-in that started in the meantime stay in the session."""
    callback_url = await sign_in()
    await late_answer()
    assert (await browser.get(callback_url)).status_code == 303


async def test_late_answer_does_not_remove_a_value_of_the_application(
    browser: httpx2.AsyncClient, late_answer: LateAnswer
) -> None:
    """A value that a route saved in the meantime stays in the session."""
    await browser.post("/cart")
    await late_answer()
    assert (await browser.get("/cart")).json() == {"cart": "book"}


async def test_late_answer_does_not_move_the_last_activity_back(
    clock: Clock, browser: httpx2.AsyncClient, late_answer: LateAnswer
) -> None:
    """A user who was active after the start of the slow request has the full idle time.

    The clock is the first fixture, so that the sign-in already uses it.
    """
    clock.advance(600)
    assert (await browser.get("/me")).status_code == 200
    await late_answer()
    clock.advance(IDLE_TIMEOUT - 1)
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize(
    ("start", "duration", "visits"),
    [(600, 400, []), (895, 10, []), (600, 400, [700, 950])],
    ids=["long request", "start before the idle timeout", "other requests in the meantime"],
)
async def test_slow_request_is_activity_until_it_ends(
    start: int,
    duration: int,
    visits: list[int],
    clock: Clock,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    start_slow_request: StartSlowRequest,
) -> None:
    """A user stays signed in after the answer of a request that ran past the idle timeout.

    The times are in seconds after the sign-in. The clock is the first fixture,
    so that the sign-in already uses it.
    """
    signed_in_at = clock.now
    await browser.get(await sign_in())
    await browser.post("/cart")
    clock.advance(start)
    late_answer = await start_slow_request()
    for visit in visits:
        clock.advance(signed_in_at + visit - clock.now)
        assert (await browser.get("/me")).status_code == 200
    clock.advance(signed_in_at + start + duration - clock.now)
    await late_answer()
    assert (await browser.get("/me")).status_code == 200
    assert (await browser.get("/cart")).json() == {"cart": "book"}


# One time limit for each value of `idle_timeout`: the idle timeout, or the
# eight hours, which are shorter than this `max_age`.
AFTER_A_LIMIT = pytest.mark.parametrize(
    ("idle_timeout", "max_age", "seconds"),
    [(IDLE_TIMEOUT, 8 * 60 * 60, 1000), (None, 10 * 60 * 60, 8 * 60 * 60 + 1)],
    ids=["idle timeout", "eight hours"],
)


@AFTER_A_LIMIT
async def test_late_answer_of_an_ended_session_does_not_delete_a_new_one(
    seconds: int,
    clock: Clock,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    start_slow_request: StartSlowRequest,
) -> None:
    """A user who signs in again while a slow request runs stays signed in.

    The request starts after a time limit ended the old session. The clock is
    the first fixture, so that the sign-in already uses it.
    """
    await browser.get(await sign_in())
    clock.advance(seconds)
    late_answer = await start_slow_request()
    await browser.get(await sign_in())
    assert (await browser.get("/me")).status_code == 200
    await late_answer()
    assert (await browser.get("/me")).status_code == 200


@AFTER_A_LIMIT
async def test_late_answer_of_an_ended_session_does_not_stop_a_new_sign_in(
    seconds: int,
    clock: Clock,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    start_slow_request: StartSlowRequest,
) -> None:
    """A user who is at the provider while a slow request answers can finish the sign-in.

    The request starts after a time limit ended the old session. The clock is
    the first fixture, so that the sign-in already uses it.
    """
    await browser.get(await sign_in())
    clock.advance(seconds)
    late_answer = await start_slow_request()
    callback_url = await sign_in()
    await late_answer()
    assert (await browser.get(callback_url)).status_code == 303
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize("max_age", [1200])
async def test_session_that_reaches_max_age_during_a_request_is_not_renewed(
    clock: Clock, browser: httpx2.AsyncClient, late_answer: LateAnswer
) -> None:
    """The answer of a slow request deletes the cookies of a session that ended while it ran.

    The clock is the first fixture, so that the sign-in already uses it.
    """
    clock.advance(1201)
    await late_answer()
    assert not any(name.startswith("__Host-fastgate_activity_") for name in browser.cookies)
    assert (await browser.get("/me")).status_code == 401
