"""Tests for the fastgate routes."""

import base64
import hashlib
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from conftest import FakeIdP
from fastapi import FastAPI

from fastgate import Provider, create_router

pytestmark = pytest.mark.anyio

ReadSession = Callable[[httpx2.Response], dict[str, Any]]


async def test_login_redirects_to_the_provider(browser: httpx2.AsyncClient) -> None:
    """The sign-in route sends the user to the authorization endpoint."""
    response = await browser.get("/auth/login")
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        "https://idp.example.com/authorize"
    )


async def test_login_sends_the_correct_parameters(browser: httpx2.AsyncClient) -> None:
    """The redirect asks for a code, with the client, the scopes, and the security values."""
    response = await browser.get("/auth/login")
    params = {
        key: values[0]
        for key, values in parse_qs(urlsplit(response.headers["location"]).query).items()
    }
    assert params["response_type"] == "code"
    assert params["client_id"] == "my-client"
    assert params["redirect_uri"] == "https://app.example.com/auth/callback"
    assert params["scope"] == "openid profile email"
    assert params["code_challenge_method"] == "S256"
    assert params["state"]
    assert params["nonce"]
    assert params["code_challenge"]


async def test_login_does_not_send_secrets(browser: httpx2.AsyncClient) -> None:
    """The client secret and the PKCE verifier do not go into the URL."""
    response = await browser.get("/auth/login")
    assert "my-secret" not in response.headers["location"]
    assert "code_verifier" not in response.headers["location"]


async def test_login_saves_the_security_values_in_the_session(
    browser: httpx2.AsyncClient, read_session: ReadSession
) -> None:
    """The session holds the nonce and the verifier that match the redirect."""
    response = await browser.get("/auth/login")
    params = parse_qs(urlsplit(response.headers["location"]).query)
    saved = read_session(response)[f"_state_oidc_{params['state'][0]}"]
    assert saved["data"]["nonce"] == params["nonce"][0]
    digest = hashlib.sha256(saved["data"]["code_verifier"].encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert challenge == params["code_challenge"][0]


async def test_login_state_expires_in_ten_minutes(
    browser: httpx2.AsyncClient, read_session: ReadSession
) -> None:
    """The saved values are short-lived."""
    response = await browser.get("/auth/login")
    (saved,) = read_session(response).values()
    assert saved["exp"] == pytest.approx(time.time() + 600, abs=5)


async def test_login_cookie_is_http_only(browser: httpx2.AsyncClient) -> None:
    """JavaScript in the page cannot read the session cookie."""
    response = await browser.get("/auth/login")
    assert "httponly" in response.headers["set-cookie"].lower()


async def test_each_login_gets_new_security_values(browser: httpx2.AsyncClient) -> None:
    """Two sign-in requests do not share `state`, `nonce`, or the PKCE challenge."""
    first = parse_qs(urlsplit((await browser.get("/auth/login")).headers["location"]).query)
    second = parse_qs(urlsplit((await browser.get("/auth/login")).headers["location"]).query)
    for name in ("state", "nonce", "code_challenge"):
        assert first[name] != second[name]


async def test_login_loads_the_metadata_only_once(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """The second sign-in request uses the cached metadata."""
    await browser.get("/auth/login")
    await browser.get("/auth/login")
    assert idp.calls == [idp.discovery_url]


async def test_login_without_a_session_middleware_fails_clearly(provider: Provider) -> None:
    """An application without `SessionMiddleware` gets a clear error."""
    app = FastAPI()
    app.include_router(create_router(provider))
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://app.example.com") as c:
        with pytest.raises(AssertionError, match="SessionMiddleware"):
            await c.get("/login")
