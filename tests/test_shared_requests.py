"""Tests for the requests to the provider that many callers share."""

from collections.abc import Awaitable, Callable
from typing import Any

import anyio
import httpx2
import pytest
from conftest import FakeIdP

from fastgate import Provider

pytestmark = pytest.mark.anyio

COUNT = 10


class SlowProvider:
    """A provider that answers after 50 ms, so that the callers overlap.

    Attributes:
        hold: The URL whose next request gets no answer. A test sets it.
        holds: True after that request arrived. Its caller waits until a test
            cancels it.
    """

    def __init__(self, idp: FakeIdP) -> None:
        """Create the provider. It holds no request."""
        self._idp = idp
        self.hold: str | None = None
        self.holds = False

    async def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Answer a request late, or not at all."""
        # Count the request when it arrives, also if its caller stops.
        response = self._idp.handle(request)
        if str(request.url) == self.hold:
            self.hold = None
            self.holds = True
            await anyio.sleep_forever()
        await anyio.sleep(0.05)
        return response


@pytest.fixture(autouse=True)
def slow_provider(idp: FakeIdP, provider: Provider) -> SlowProvider:
    """Put a slow provider in place of the fake one."""
    slow = SlowProvider(idp)
    provider.client.client_kwargs["transport"] = httpx2.MockTransport(slow.handle)
    return slow


async def until(condition: Callable[[], bool]) -> None:
    """Wait until the condition is true. The order of the steps then does not depend on time."""
    while not condition():
        await anyio.sleep(0.001)


def callers_that_wait(shared: Any) -> int:
    """Return the number of callers that wait for the request of another caller."""
    outcome = shared._outcome
    return 0 if outcome is None else outcome.ended.statistics().tasks_waiting


async def call_at_the_same_moment(call: Callable[[], Awaitable[Any]]) -> list[Any]:
    """Start `COUNT` calls at once, and return their results or their errors."""
    results: list[Any] = []

    async def run() -> None:
        try:
            results.append(await call())
        except Exception as error:
            results.append(error)

    with anyio.fail_after(5):
        async with anyio.create_task_group() as task_group:
            for _ in range(COUNT):
                task_group.start_soon(run)
    return results


async def results_after_the_first_caller_stops(
    call: Callable[[], Awaitable[Any]], slow_provider: SlowProvider, url: str, shared: Any
) -> list[Any]:
    """Cancel the caller that sent the request, and return the results of two others.

    Args:
        call: The call that each caller makes.
        slow_provider: The provider. It gives no answer to the first caller.
        url: The URL of the request.
        shared: The shared request that the two others wait for.
    """
    results: list[Any] = []
    first = anyio.CancelScope()
    slow_provider.hold = url

    async def run_first() -> None:
        with first:
            await call()

    async def run() -> None:
        results.append(await call())

    with anyio.fail_after(5):
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(run_first)
            await until(lambda: slow_provider.holds)
            task_group.start_soon(run)
            task_group.start_soon(run)
            await until(lambda: callers_that_wait(shared) == 2)
            first.cancel()
    return results


async def test_first_calls_share_one_discovery_request(idp: FakeIdP, provider: Provider) -> None:
    """The callers that find an empty cache wait for the request of the first one."""
    assert await call_at_the_same_moment(provider.metadata) == [idp.metadata] * COUNT
    assert idp.calls == [idp.discovery_url]


async def test_failed_first_load_reaches_each_caller_and_does_not_stay(
    idp: FakeIdP, provider: Provider
) -> None:
    """Each caller gets the error, and the next call sends a new request."""
    idp.down = True
    errors = await call_at_the_same_moment(provider.metadata)
    assert [type(error) for error in errors] == [httpx2.HTTPStatusError] * COUNT
    assert idp.calls == [idp.discovery_url]
    idp.down = False
    assert await provider.metadata() == idp.metadata
    assert idp.calls == [idp.discovery_url] * 2


async def test_cancelled_caller_does_not_stop_the_first_load_of_the_others(
    idp: FakeIdP, provider: Provider, slow_provider: SlowProvider
) -> None:
    """One of the callers that wait sends the request again, for all of them."""
    results = await results_after_the_first_caller_stops(
        provider.metadata, slow_provider, idp.discovery_url, provider.client._first_load
    )
    assert results == [idp.metadata] * 2
    assert idp.calls == [idp.discovery_url] * 2
