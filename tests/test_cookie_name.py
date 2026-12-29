"""Tests for the names of the cookies, which an application can choose."""

import string
from collections.abc import Callable
from typing import Any

import httpx2
import pytest
from conftest import SECRET_KEY, FakeIdP, add_me_route, make_app, open_browser
from fastapi import FastAPI

from fastgate import Provider, ProviderConfig, add_session_middleware, create_router

pytestmark = pytest.mark.anyio

# Two applications on one host. A browser does not separate the cookies of two ports.
ONE = "https://localhost:8000"
TWO = "https://localhost:8001"


@pytest.mark.parametrize("idle_timeout", [None, 900])
async def test_two_applications_on_one_host_keep_their_users_signed_in(
    idle_timeout: int | None, idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """With their own cookie names, a sign-in at one application keeps the other session."""

    def application(origin: str, **session_options: Any) -> httpx2.ASGITransport:
        config = make_config(redirect_uri=f"{origin}/auth/callback")
        app = FastAPI()
        add_session_middleware(app, idle_timeout=idle_timeout, **session_options)
        provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
        app.include_router(create_router(provider), prefix="/auth")
        add_me_route(app)
        return httpx2.ASGITransport(app=app)

    mounts = {
        "all://localhost:8000": application(ONE, secret_key=SECRET_KEY, cookie_name="one"),
        "all://localhost:8001": application(TWO, secret_key=SECRET_KEY[::-1], cookie_name="two"),
        "all://idp.example.com": httpx2.MockTransport(idp.handle),
    }
    async with httpx2.AsyncClient(mounts=mounts, follow_redirects=True) as browser:
        await browser.get(f"{ONE}/auth/login")
        await browser.get(f"{TWO}/auth/login")

        assert (await browser.get(f"{ONE}/me")).status_code == 200
        assert (await browser.get(f"{TWO}/me")).status_code == 200


@pytest.mark.parametrize(("https_only", "prefix"), [(True, "__Host-"), (False, "")])
async def test_cookie_name_is_part_of_the_names_of_both_cookies(
    https_only: bool, prefix: str, provider: Provider, idp: FakeIdP
) -> None:
    """The name replaces `fastgate` in the name of each of the two cookies."""
    app = make_app(provider, cookie_name="shop", idle_timeout=900, https_only=https_only)
    async with open_browser(app) as browser:
        response = await browser.get("/auth/login")
        response = await browser.get(idp.authorize(response.headers["location"]))

    session, activity = sorted(response.cookies, key=lambda name: "_activity_" in name)
    assert session == f"{prefix}shop_session"
    assert activity.startswith(f"{prefix}shop_activity_")


async def test_cookie_name_can_have_each_permitted_character(
    provider: Provider, idp: FakeIdP
) -> None:
    """The documentation permits letters, digits, and these other characters."""
    cookie_name = string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~"
    async with open_browser(make_app(provider, cookie_name=cookie_name)) as c:
        response = await c.get("/auth/login")
        await c.get(idp.authorize(response.headers["location"]))
        assert (await c.get("/me")).status_code == 200


@pytest.mark.parametrize(
    "cookie_name", ["", "my app", "app;", "app=1", "app,2", "a/b", "café", "a\n"]
)
def test_cookie_name_with_a_forbidden_character_is_rejected(cookie_name: str) -> None:
    """A browser drops or changes a cookie with such a name, so the application must not start."""
    with pytest.raises(ValueError, match="cookie_name"):
        add_session_middleware(FastAPI(), secret_key=SECRET_KEY, cookie_name=cookie_name)
