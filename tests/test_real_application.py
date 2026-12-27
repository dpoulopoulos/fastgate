"""Tests for the parts that each real application uses, and that the other tests replace.

The other tests give `Provider` a mock transport, and send only HTTP requests
to the application. Here, `Provider` uses its default HTTP client with a real
HTTP server on `localhost`, and the application starts as a server starts it.
"""

import threading
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Annotated

import httpx2
import pytest
from conftest import FakeIdP
from fastapi import Depends, FastAPI
from starlette.testclient import TestClient

from fastgate import (
    Provider,
    ProviderConfig,
    User,
    add_session_middleware,
    create_router,
    current_user,
)

SECRET_KEY = "test-secret-key-with-more-than-32-characters"


class LocalIdP(FakeIdP):
    """A fake provider behind a real HTTP server on `localhost`.

    Attributes:
        server: The HTTP server. Its port is free, and the system selected it.
    """

    def __init__(self) -> None:
        """Start to listen on a free port. The issuer uses plain HTTP, as a local provider does."""
        idp = self

        class Handler(BaseHTTPRequestHandler):
            """Give each HTTP request to the fake provider, and send its answer back."""

            def do_GET(self) -> None:
                self._answer()

            def do_POST(self) -> None:
                self._answer()

            def _answer(self) -> None:
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                request = httpx2.Request(
                    self.command,
                    f"{idp.issuer}{self.path}",
                    headers=dict(self.headers.items()),
                    content=body,
                )
                response = idp.handle(request)
                self.send_response(response.status_code)
                self.send_header("content-type", response.headers.get("content-type", ""))
                self.send_header("content-length", str(len(response.content)))
                self.end_headers()
                self.wfile.write(response.content)

            def log_message(self, format: str, *args: object) -> None:
                """Write nothing. The fake provider counts the requests itself."""

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        super().__init__(issuer=f"http://127.0.0.1:{self.server.server_port}")


@pytest.fixture
def local_idp(monkeypatch: pytest.MonkeyPatch) -> Iterator[LocalIdP]:
    """Return a fake provider that answers real HTTP requests on `localhost`."""
    # A proxy of the machine that runs the tests must not get these requests.
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    idp = LocalIdP()
    thread = threading.Thread(target=idp.server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    yield idp
    idp.server.shutdown()
    idp.server.server_close()
    thread.join()


def make_app(provider: Provider, **session_options: int) -> FastAPI:
    """Return an application with the fastgate routes and a protected route."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, **session_options)
    app.include_router(create_router(provider), prefix="/auth")

    @app.get("/me")
    async def me(user: Annotated[User, Depends(current_user)]) -> User:
        return user

    return app


@pytest.mark.anyio
@pytest.mark.parametrize("claims_from_userinfo", [False, True], ids=["ID token", "UserInfo"])
async def test_sign_in_with_the_default_http_client(
    claims_from_userinfo: bool, local_idp: LocalIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """A provider with no `transport`, as in the quick start, signs a user in over real HTTP."""
    if claims_from_userinfo:
        local_idp.claims.update(email=None, name=None)
    provider = Provider(make_config(issuer=local_idp.issuer))
    transport = httpx2.ASGITransport(app=make_app(provider))
    async with httpx2.AsyncClient(transport=transport, base_url="https://app.example.com") as c:
        response = await c.get("/auth/login")
        assert response.status_code == 302
        response = await c.get(local_idp.authorize(response.headers["location"]))
        assert response.status_code == 303
        user = (await c.get("/me")).json()
    assert user["id"] == "user-1"
    assert user["issuer"] == local_idp.issuer
    assert user["email"] == "ada@example.com"
    expected = [local_idp.discovery_url, local_idp.token_url, local_idp.jwks_url]
    assert local_idp.calls == expected + [local_idp.userinfo_url] * claims_from_userinfo


@pytest.mark.parametrize("session_options", [{}, {"idle_timeout": 900}], ids=["default", "idle"])
def test_application_starts_and_stops(session_options: dict[str, int], provider: Provider) -> None:
    """The startup and the shutdown of the server go through the session middleware.

    These messages are not HTTP requests, so they have no session.
    """
    events: list[str] = []

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        events.append("startup")
        yield
        events.append("shutdown")

    app = make_app(provider, **session_options)
    app.router.lifespan_context = lifespan
    with TestClient(app, base_url="https://app.example.com") as client:
        assert events == ["startup"]
        assert client.get("/me").status_code == 401
    assert events == ["startup", "shutdown"]
