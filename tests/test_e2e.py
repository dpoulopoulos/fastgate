"""End-to-end tests of the full sign-in flow, against the fake OIDC provider.

The browser follows each redirect, as a real browser does. Thus no test code
carries a value from one step to the next.
"""

import httpx2
import pytest
from conftest import FakeIdP

pytestmark = pytest.mark.anyio

ADA = {
    "id": "user-1",
    "issuer": "https://idp.example.com",
    "email": "ada@example.com",
    "name": "Ada Lovelace",
    "email_verified": None,
}


async def test_full_flow_sign_in_callback_protected_route_sign_out(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A user signs in, sees a protected route, and signs out."""
    # Before sign-in, the protected route is closed.
    assert (await browser.get("/me")).status_code == 401

    # Sign in: the application, then the provider, then the callback, then the home page.
    response = await browser.get("/auth/login", follow_redirects=True)
    assert [(step.status_code, step.url.host, step.url.path) for step in response.history] == [
        (302, "app.example.com", "/auth/login"),
        (302, "idp.example.com", "/authorize"),
        (303, "app.example.com", "/auth/callback"),
    ]
    assert response.status_code == 200
    assert response.url == "https://app.example.com/"

    # The application got the provider data over HTTP: discovery, then token, then keys.
    assert [url.split("?")[0] for url in idp.calls] == [
        idp.discovery_url,
        f"{idp.metadata['authorization_endpoint']}",
        idp.token_url,
        idp.jwks_url,
    ]

    # After sign-in, the protected route returns the user.
    response = await browser.get("/me")
    assert response.status_code == 200
    assert response.json() == ADA

    # Sign out, and the protected route is closed again.
    response = await browser.post("/auth/logout", follow_redirects=True)
    assert response.status_code == 200
    assert response.url == "https://app.example.com/"
    assert (await browser.get("/me")).status_code == 401


async def test_second_sign_in_after_sign_out_works(browser: httpx2.AsyncClient) -> None:
    """A user can sign in again after sign-out."""
    await browser.get("/auth/login", follow_redirects=True)
    await browser.post("/auth/logout")
    assert (await browser.get("/me")).status_code == 401
    await browser.get("/auth/login", follow_redirects=True)
    assert (await browser.get("/me")).json() == ADA


async def test_user_who_cancels_at_the_provider_is_not_signed_in(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A sign-in that the user cancels ends with a clear error and no session."""
    idp.deny = True
    response = await browser.get("/auth/login", follow_redirects=True)
    assert response.url.path == "/auth/callback"
    assert response.status_code == 400
    assert response.json()["detail"]["error"] == "access_denied"
    assert (await browser.get("/me")).status_code == 401


async def test_two_browsers_have_separate_sessions(
    browser: httpx2.AsyncClient, other_browser: httpx2.AsyncClient
) -> None:
    """A sign-in in one browser does not sign in another browser."""
    await browser.get("/auth/login", follow_redirects=True)
    assert (await browser.get("/me")).status_code == 200
    assert (await other_browser.get("/me")).status_code == 401
