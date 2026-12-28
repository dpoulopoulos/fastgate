"""Tests for the code that the README and the pages of the documentation show.

A new user runs the code of the README and the quick start first. The tests take
the code from the pages and run it, so that a page cannot show code that does not
work.
"""

import ast
import json
import re
import textwrap
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from conftest import ISSUER, FakeIdP, make_app
from fastapi import FastAPI

from fastgate import Provider

pytestmark = pytest.mark.anyio

ROOT = Path(__file__).parent.parent
PAGES = {"README": ROOT / "README.md", "quick start": ROOT / "docs" / "source" / "quickstart.md"}
USAGE = ROOT / "docs" / "source" / "usage.md"
# A fenced code block, also one that a list item indents.
CODE_BLOCK = re.compile(r"^( *)```(\w+)\n(.*?)^\1```$", re.DOTALL | re.MULTILINE)


def code_blocks(page: str, language: str) -> list[str]:
    """Return the code blocks of a page in one language, without the indentation of the page."""
    text = (PAGES | {"usage": USAGE})[page].read_text()
    return [textwrap.dedent(code) for _, lang, code in CODE_BLOCK.findall(text) if lang == language]


def application_code(page: str) -> str:
    """Return the code of the small application that a page shows."""
    (code,) = [block for block in code_blocks(page, "python") if "FastAPI()" in block]
    return code


def shown_user() -> dict[str, Any]:
    """Return the answer of `/me` that the quick start shows for a signed-in user."""
    (answer,) = [block for block in code_blocks("quick start", "json") if '"id"' in block]
    user: dict[str, Any] = json.loads(answer)
    return user


@pytest.fixture(params=list(PAGES))
def page(request: pytest.FixtureRequest) -> str:
    """Return the name of a page with the code of the application."""
    name: str = request.param
    return name


@pytest.fixture
def page_app(page: str, idp: FakeIdP, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    """Return the application that the code of a page makes, connected to the fake provider."""
    monkeypatch.setenv("FASTGATE_ISSUER", ISSUER)
    monkeypatch.setenv("FASTGATE_CLIENT_ID", "my-client")
    monkeypatch.setenv("FASTGATE_CLIENT_SECRET", "my-secret")
    monkeypatch.setenv("FASTGATE_REDIRECT_URI", "https://app.example.com/auth/callback")
    monkeypatch.setenv("SESSION_SECRET", "test-secret-key-with-more-than-32-characters")
    namespace: dict[str, Any] = {"__name__": "main"}
    exec(compile(application_code(page), f"<{page}>", "exec"), namespace)  # noqa: S102
    # The code has no transport, because a real application talks to a real provider.
    namespace["provider"].client.client_kwargs["transport"] = httpx2.MockTransport(idp.handle)
    app: FastAPI = namespace["app"]
    return app


@pytest.fixture
async def page_browser(idp: FakeIdP, page_app: FastAPI) -> AsyncIterator[httpx2.AsyncClient]:
    """Return a browser that reaches the application of the page and the fake provider."""
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=page_app),
        mounts={"all://idp.example.com": httpx2.MockTransport(idp.handle)},
        base_url="https://app.example.com",
    ) as client:
        yield client


async def test_code_of_the_page_signs_a_user_in(page_browser: httpx2.AsyncClient) -> None:
    """The steps that the page gives work: `/me` is closed, then the sign-in, then `/me` opens."""
    response = await page_browser.get("/me")
    assert response.status_code == 401
    assert response.json() == {"detail": "Not signed in"}

    response = await page_browser.get("/auth/login", follow_redirects=True)
    # The small application has no page at `/`, as the quick start says.
    assert response.url == "https://app.example.com/"
    assert response.status_code == 404

    response = await page_browser.get("/me")
    assert response.status_code == 200
    assert response.json()["id"] == "user-1"


async def test_user_of_the_page_has_the_fields_that_the_quick_start_shows(
    page_browser: httpx2.AsyncClient,
) -> None:
    """The answer of `/me` in the quick start has the fields of a real answer, in the same order."""
    await page_browser.get("/auth/login", follow_redirects=True)
    user = (await page_browser.get("/me")).json()
    assert list(shown_user()) == list(user)


def test_quick_start_shows_the_answer_for_a_visitor() -> None:
    """The quick start shows the answer of `/me` before the sign-in."""
    assert {"detail": "Not signed in"} in [
        json.loads(block) for block in code_blocks("quick start", "json")
    ]


def test_the_two_pages_show_the_same_code() -> None:
    """The README and the quick start differ only in their comments."""
    readme, quick_start = (ast.dump(ast.parse(application_code(page))) for page in PAGES)
    assert readme == quick_start


@pytest.fixture
async def same_origin_browser(
    idp: FakeIdP, provider: Provider
) -> AsyncIterator[httpx2.AsyncClient]:
    """Return a signed-in browser, at an application with the `same_origin` example."""
    (code,) = [block for block in code_blocks("usage", "python") if "def same_origin" in block]
    app = make_app(provider)
    exec(compile(code, "<usage>", "exec"), {"app": app})  # noqa: S102
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        mounts={"all://idp.example.com": httpx2.MockTransport(idp.handle)},
        base_url="https://app.example.com",
    ) as client:
        await client.get("/auth/login", follow_redirects=True)
        yield client


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({"sec-fetch-site": "cross-site"}, 403),
        ({"sec-fetch-site": "same-site"}, 403),
        ({"sec-fetch-site": "same-origin"}, 200),
        ({"sec-fetch-site": "none"}, 200),
        ({}, 200),
    ],
    ids=["other site", "different subdomain", "same origin", "user action", "no header"],
)
async def test_same_origin_example_of_the_usage_page(
    same_origin_browser: httpx2.AsyncClient, headers: dict[str, str], status: int
) -> None:
    """The example refuses a form of a different origin, and accepts the other requests."""
    response = await same_origin_browser.post("/subscription/cancel", data={}, headers=headers)
    assert response.status_code == status
