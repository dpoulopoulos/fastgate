"""Tests for the current-user dependency in a WebSocket route."""

from collections.abc import Callable, Iterator
from typing import Annotated

import pytest
from conftest import Clock, FakeIdP
from fastapi import APIRouter, Depends, FastAPI, WebSocket
from starlette.testclient import TestClient, WebSocketDenialResponse

from fastgate import Provider, User, add_session_middleware, create_router, current_user

# The two forms of the dependency: a parameter of the route, and a router.
# The URLs have the host of the application, so that the browser sends its cookie.
PATHS = ["wss://app.example.com/ws", "wss://app.example.com/private/ws"]


@pytest.fixture
def make_client(provider: Provider) -> Iterator[Callable[..., TestClient]]:
    """Return a function that makes a browser for an application with two WebSocket routes.

    The function gives its arguments to `add_session_middleware`.
    """
    clients: list[TestClient] = []

    def _make_client(**session_options: int) -> TestClient:
        app = FastAPI()
        add_session_middleware(
            app, secret_key="test-secret-key-with-more-than-32-characters", **session_options
        )
        app.include_router(create_router(provider), prefix="/auth")

        @app.websocket("/ws")
        async def by_parameter(
            websocket: WebSocket, user: Annotated[User, Depends(current_user)]
        ) -> None:
            await websocket.accept()
            await websocket.send_json({"id": user.id})
            await websocket.close()

        private = APIRouter(prefix="/private", dependencies=[Depends(current_user)])

        @private.websocket("/ws")
        async def by_router(websocket: WebSocket) -> None:
            await websocket.accept()
            await websocket.send_json({"id": "a signed-in user"})
            await websocket.close()

        app.include_router(private)
        client = TestClient(app, base_url="https://app.example.com", follow_redirects=False)
        clients.append(client)
        return client

    yield _make_client
    for client in clients:
        client.close()


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    """Return a browser for an application with the default session options."""
    return make_client()


def sign_in(client: TestClient, idp: FakeIdP) -> None:
    """Sign the user in with a full sign-in at the fake provider."""
    response = client.get("/auth/login")
    assert client.get(idp.authorize(response.headers["location"])).status_code == 303


def status_of_refused_connection(client: TestClient, path: str) -> int:
    """Try to connect, and return the status that refuses the connection."""
    with pytest.raises(WebSocketDenialResponse) as refused, client.websocket_connect(path):
        pass
    return refused.value.status_code


@pytest.mark.parametrize("path", PATHS)
def test_signed_in_user_can_connect(client: TestClient, idp: FakeIdP, path: str) -> None:
    """A signed-in user can open a WebSocket route that has the dependency."""
    sign_in(client, idp)
    with client.websocket_connect(path) as websocket:
        assert websocket.receive_json()["id"] in ("user-1", "a signed-in user")


def test_websocket_route_gets_the_user(client: TestClient, idp: FakeIdP) -> None:
    """The dependency gives the signed-in user to a WebSocket route."""
    sign_in(client, idp)
    with client.websocket_connect(PATHS[0]) as websocket:
        assert websocket.receive_json() == {"id": "user-1"}


@pytest.mark.parametrize("path", PATHS)
def test_visitor_cannot_connect(client: TestClient, path: str) -> None:
    """A visitor who did not sign in gets the status 401, and the connection does not open."""
    assert status_of_refused_connection(client, path) == 401


@pytest.mark.parametrize("path", PATHS)
def test_user_cannot_connect_after_sign_out(client: TestClient, idp: FakeIdP, path: str) -> None:
    """A user who signed out cannot open a WebSocket route."""
    sign_in(client, idp)
    client.post("/auth/logout")
    assert status_of_refused_connection(client, path) == 401


@pytest.mark.parametrize("path", PATHS)
def test_user_cannot_connect_after_the_session_ends(
    client: TestClient, idp: FakeIdP, clock: Clock, path: str
) -> None:
    """A session that is older than its lifetime cannot open a WebSocket route."""
    sign_in(client, idp)
    clock.advance(8 * 60 * 60 + 1)
    assert status_of_refused_connection(client, path) == 401


@pytest.mark.parametrize("path", PATHS)
def test_idle_user_cannot_connect(
    make_client: Callable[..., TestClient], idp: FakeIdP, clock: Clock, path: str
) -> None:
    """A user who made no request for longer than the idle timeout cannot connect."""
    client = make_client(idle_timeout=900)
    sign_in(client, idp)
    clock.advance(901)
    assert status_of_refused_connection(client, path) == 401


def test_open_websocket_is_not_activity(
    make_client: Callable[..., TestClient], idp: FakeIdP, clock: Clock
) -> None:
    """A WebSocket connection sends no cookie, so it does not keep an idle user signed in."""
    client = make_client(idle_timeout=900)
    sign_in(client, idp)
    clock.advance(600)
    with client.websocket_connect(PATHS[0]) as websocket:
        websocket.receive_json()
    clock.advance(600)
    assert status_of_refused_connection(client, PATHS[0]) == 401
