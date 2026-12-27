"""Tests for the example application in `examples/`.

They keep the example in step with the library. See `test_docs_code.py` for
the code of the README and the quick start.
"""

import httpx2
import pytest

pytestmark = pytest.mark.anyio


async def test_home_page_is_public_and_links_to_sign_in(
    example_browser: httpx2.AsyncClient,
) -> None:
    """A visitor sees the home page, with a link to sign in."""
    response = await example_browser.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert 'href="/auth/login"' in response.text


async def test_home_page_signs_out_with_a_post_form(
    example_browser: httpx2.AsyncClient,
) -> None:
    """The sign-out control is a form, because the route accepts only POST."""
    response = await example_browser.get("/")
    assert '<form method="post" action="/auth/logout">' in response.text


async def test_example_full_flow(example_browser: httpx2.AsyncClient) -> None:
    """The example signs a user in, shows the user, and signs the user out."""
    assert (await example_browser.get("/me")).status_code == 401

    response = await example_browser.get("/auth/login", follow_redirects=True)
    assert response.url == "https://app.example.com/"

    response = await example_browser.get("/me")
    assert response.json() == {
        "id": "user-1",
        "issuer": "https://idp.example.com",
        "email": "ada@example.com",
        "name": "Ada Lovelace",
        "email_verified": None,
    }

    await example_browser.post("/auth/logout")
    assert (await example_browser.get("/me")).status_code == 401


async def test_example_cookie_is_secure_by_default(example_browser: httpx2.AsyncClient) -> None:
    """Without `SESSION_HTTPS_ONLY=false`, the example keeps the safe default."""
    response = await example_browser.get("/auth/login")
    assert "secure" in response.headers["set-cookie"].lower()
