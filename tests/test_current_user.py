"""Tests for the current-user dependency."""

import base64
import json
from collections.abc import Awaitable, Callable

import httpx2
import pytest

pytestmark = pytest.mark.anyio

SignIn = Callable[[], Awaitable[str]]


async def test_protected_route_returns_the_user_after_sign_in(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A route with the dependency gets the signed-in user."""
    await browser.get(await sign_in())
    response = await browser.get("/me")
    assert response.status_code == 200
    assert response.json() == {
        "id": "user-1",
        "issuer": "https://idp.example.com",
        "email": "ada@example.com",
        "name": "Ada Lovelace",
        "email_verified": None,
    }


async def test_protected_route_responds_401_without_sign_in(browser: httpx2.AsyncClient) -> None:
    """A visitor who did not sign in gets the status 401."""
    response = await browser.get("/me")
    assert response.status_code == 401
    assert response.json() == {"detail": "Not signed in"}


async def test_protected_route_responds_401_in_the_middle_of_a_sign_in(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A user who started the sign-in, but did not finish it, is not signed in."""
    await sign_in()
    assert (await browser.get("/me")).status_code == 401


async def test_protected_route_responds_401_with_a_forged_cookie(
    browser: httpx2.AsyncClient,
) -> None:
    """A cookie without a valid signature does not sign anybody in."""
    user = {"id": "user-1", "issuer": "https://idp.example.com", "exp": 4_000_000_000}
    payload = base64.b64encode(json.dumps({"_fastgate_user": user}).encode()).decode()
    forged = f"{payload}.aaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbb"
    browser.cookies.set("fastgate_session", forged)
    assert (await browser.get("/me")).status_code == 401
