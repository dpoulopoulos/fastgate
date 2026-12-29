"""Shared fixtures and helpers for the tests."""

import base64
import hashlib
import importlib.util
import itertools
import json
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit

import httpx2
import pytest
from fastapi import APIRouter, Depends, FastAPI, Request
from itsdangerous import URLSafeSerializer
from joserfc import jwt
from joserfc.jwk import ECKey, OKPKey, RSAKey
from starlette.types import ASGIApp

from fastgate import (
    Provider,
    ProviderConfig,
    User,
    add_session_middleware,
    create_router,
    current_user,
)

ISSUER = "https://idp.example.com"
SECRET_KEY = "test-secret-key-with-more-than-32-characters"
# The type of the `sign_in` fixture.
SignIn = Callable[[], Awaitable[str]]


def _new_signing_key(kid: str | None) -> RSAKey:
    """Return a new RSA key for ID token signatures. Without `kid`, it has no key ID."""
    parameters = {"use": "sig", "alg": "RS256"} | ({"kid": kid} if kid else {})
    return RSAKey.generate_key(2048, parameters=parameters)


# RSA keys are slow to make, so all the tests share these.
SIGNING_KEY = _new_signing_key("key-1")
OTHER_KEY = _new_signing_key("key-1")
# The key that the provider uses after it changes its key. It has a new key ID.
ROTATED_KEY = _new_signing_key("key-2")
# Two keys with no key ID. A provider with only one key does not need a key ID.
NO_KID_KEY = _new_signing_key(None)
OTHER_NO_KID_KEY = _new_signing_key(None)


class _EscapingEncoder(json.JSONEncoder):
    """Write non-ASCII text as escapes, so that a claim can hold half of an emoji."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**{**options, "ensure_ascii": True})


class FakeIdP:
    """A fake OIDC provider that signs users in and counts the requests it receives.

    Attributes:
        issuer: The issuer URL of the fake.
        discovery_url: The URL of the discovery document.
        jwks_url: The URL of the signing keys.
        token_url: The URL of the token endpoint.
        userinfo_url: The URL of the UserInfo endpoint.
        jwks: The signing keys that the fake returns. A test can replace them, but
            must not change them in place, because all the fakes share them.
        metadata: The discovery document that the fake returns. A test can change it.
        calls: The URLs of the requests that the fake received, in order.
        signing_key: The key that signs the ID tokens. A test can change it.
        claims: Claims to add to the ID token, or to replace. The value `None`
            removes a claim.
        token_response: Fields to add to the token response, or to replace. The
            value `None` removes a field.
        token_requests: The form fields of each token request, in order.
        token_headers: The headers of each token request, in order.
        client_secret: The secret that each client must send to the token endpoint.
        userinfo: Claims to add to the UserInfo response, or to replace. The
            value `None` removes a claim.
        down: If true, the fake answers each request with the status 503.
        unreachable: If true, the connection to the fake fails.
        responses: A fixed answer for a URL, in place of the normal answer.
        deny: If true, the user cancels the sign-in at the authorization endpoint.
    """

    jwks: dict[str, Any] = {"keys": [SIGNING_KEY.as_dict(private=False)]}

    def __init__(self, issuer: str = ISSUER) -> None:
        """Create a fake provider with valid metadata and no calls.

        Args:
            issuer: The issuer URL. A fake behind a real HTTP server has its own.
        """
        self.issuer = issuer
        self.discovery_url = f"{issuer}/.well-known/openid-configuration"
        self.jwks_url = f"{issuer}/jwks"
        self.authorize_url = f"{issuer}/authorize"
        self.token_url = f"{issuer}/token"
        self.userinfo_url = f"{issuer}/userinfo"
        self.metadata: dict[str, Any] = {
            "issuer": issuer,
            "authorization_endpoint": self.authorize_url,
            "token_endpoint": self.token_url,
            "userinfo_endpoint": self.userinfo_url,
            "jwks_uri": self.jwks_url,
            "id_token_signing_alg_values_supported": ["RS256"],
        }
        self.calls: list[str] = []
        self.signing_key: ECKey | OKPKey | RSAKey = SIGNING_KEY
        self.claims: dict[str, Any] = {}
        self.token_response: dict[str, Any] = {}
        self.token_requests: list[dict[str, str]] = []
        self.token_headers: list[httpx2.Headers] = []
        self.client_secret = "my-secret"
        self.userinfo: dict[str, Any] = {}
        self.down = False
        self.unreachable = False
        self.responses: dict[str, httpx2.Response] = {}
        self.deny = False
        self._codes: dict[str, dict[str, str]] = {}
        self._code_numbers = itertools.count(1)

    def use_key(self, key: ECKey | OKPKey | RSAKey) -> None:
        """Change the signing key, as a provider does from time to time."""
        self.signing_key = key
        self.jwks = {"keys": [key.as_dict(private=False)]}

    def move_token_endpoint(self) -> None:
        """Move the token endpoint to a new URL. The old URL answers 404."""
        self.token_url = f"{self.issuer}/token-2"
        self.metadata["token_endpoint"] = self.token_url

    def authorize(self, authorization_url: str) -> str:
        """Sign the user in, as the authorization endpoint does.

        Args:
            authorization_url: The URL that the application sent the user to.

        Returns:
            The URL that the provider sends the user back to, with a code and the state.
        """
        params = {
            key: values[0] for key, values in parse_qs(urlsplit(authorization_url).query).items()
        }
        code = f"code-{next(self._code_numbers)}"
        self._codes[code] = params
        return f"{params['redirect_uri']}?{urlencode({'code': code, 'state': params['state']})}"

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Answer the requests to each endpoint of the provider."""
        url = str(request.url)
        self.calls.append(url)
        if self.unreachable:
            raise httpx2.ConnectError("The connection failed.", request=request)
        if self.down:
            return httpx2.Response(503)
        if url in self.responses:
            return self.responses[url]
        if url.split("?")[0] == self.authorize_url:
            return self._authorize(request)
        if url == self.discovery_url:
            return httpx2.Response(200, json=self.metadata)
        if url == self.jwks_url:
            return httpx2.Response(200, json=self.jwks)
        if url == self.token_url:
            return self._token(request)
        if url == self.userinfo_url:
            return self._userinfo(request)
        return httpx2.Response(404)

    def _authorize(self, request: httpx2.Request) -> httpx2.Response:
        """Send the browser back to the application, as the authorization endpoint does."""
        params = request.url.params
        if params.get("response_type") != "code" or "openid" not in params.get("scope", ""):
            return httpx2.Response(400, json={"error": "invalid_request"})
        if self.deny:
            answer = urlencode({"error": "access_denied", "state": params["state"]})
            return httpx2.Response(302, headers={"location": f"{params['redirect_uri']}?{answer}"})
        return httpx2.Response(302, headers={"location": self.authorize(str(request.url))})

    def _token(self, request: httpx2.Request) -> httpx2.Response:
        """Exchange a code for tokens, as the token endpoint does."""
        form = {key: values[0] for key, values in parse_qs(request.content.decode()).items()}
        self.token_requests.append(form)
        self.token_headers.append(request.headers)
        client_id = self._authenticated_client(request, form)
        if client_id is None:
            return httpx2.Response(401, json={"error": "invalid_client"})
        sign_in = self._codes.pop(form.get("code", ""), None)
        if (
            sign_in is None
            or sign_in["client_id"] != client_id
            or sign_in["redirect_uri"] != form.get("redirect_uri")
            or not self._pkce_matches(sign_in, form)
        ):
            return httpx2.Response(400, json={"error": "invalid_grant"})
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": "user-1",
            "aud": sign_in["client_id"],
            "exp": now + 300,
            "iat": now,
            "nonce": sign_in["nonce"],
            "email": "ada@example.com",
            "name": "Ada Lovelace",
        }
        header = _merge({"alg": self.signing_key.alg}, {"kid": self.signing_key.kid})
        id_token = jwt.encode(
            header,
            _merge(claims, self.claims),
            self.signing_key,
            # Without the list, joserfc does not sign with EdDSA.
            algorithms=[header["alg"]],
            encoder_cls=_EscapingEncoder,
        )
        response = {
            "access_token": "access-token-1",
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": id_token,
        }
        return httpx2.Response(200, json=_merge(response, self.token_response))

    def _userinfo(self, request: httpx2.Request) -> httpx2.Response:
        """Return the claims of the user, as the UserInfo endpoint does."""
        if request.headers.get("authorization") != "Bearer access-token-1":
            return httpx2.Response(401, json={"error": "invalid_token"})
        claims = {"sub": "user-1", "email": "ada@example.com", "name": "Ada Lovelace"}
        content = json.dumps(_merge(claims, self.userinfo))
        return httpx2.Response(200, content=content, headers={"content-type": "application/json"})

    def _authenticated_client(self, request: httpx2.Request, form: dict[str, str]) -> str | None:
        """Return the ID of the client that sent the correct secret, or `None`.

        The fake accepts only the methods that its metadata lists. Without the
        list, it accepts only `client_secret_basic`, as the specification says.
        With that method, it decodes the ID and the secret, as
        RFC 6749, section 2.3.1 says.
        """
        methods = self.metadata.get("token_endpoint_auth_methods_supported") or [
            "client_secret_basic"
        ]
        scheme, _, credentials = request.headers.get("authorization", "").partition(" ")
        if "client_secret_basic" in methods and scheme == "Basic":
            encoded_id, _, encoded_secret = base64.b64decode(credentials).decode().partition(":")
            client_id, secret = unquote_plus(encoded_id), unquote_plus(encoded_secret)
        elif "client_secret_post" in methods:
            client_id, secret = form.get("client_id", ""), form.get("client_secret", "")
        else:
            return None
        return client_id if client_id and secret == self.client_secret else None

    @staticmethod
    def _pkce_matches(sign_in: dict[str, str], form: dict[str, str]) -> bool:
        """Tell if the verifier in the token request matches the challenge of the sign-in."""
        digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        return challenge == sign_in["code_challenge"]


class Clock:
    """The time that the application, the fake provider, and the browser see."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Stop the time at a fixed moment."""
        self.now = 1_800_000_000.0
        monkeypatch.setattr("time.time", lambda: self.now)

    def advance(self, seconds: float) -> None:
        """Move the time forward."""
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Return a clock that the test moves."""
    return Clock(monkeypatch)


def _merge(values: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    """Return `values` with the overrides applied. The override `None` removes a key."""
    merged = {**values, **overrides}
    return {key: value for key, value in merged.items() if value is not None}


@pytest.fixture
def anyio_backend() -> str:
    """Run the async tests on asyncio only."""
    return "asyncio"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove the fastgate variables of the machine that runs the tests."""
    for name in list(os.environ):
        if name.startswith("FASTGATE_"):
            monkeypatch.delenv(name)


@pytest.fixture
def make_config() -> Callable[..., ProviderConfig]:
    """Return a function that makes a valid configuration, with optional overrides."""

    def _make_config(**overrides: object) -> ProviderConfig:
        values: dict[str, object] = {
            "issuer": ISSUER,
            "client_id": "my-client",
            "client_secret": "my-secret",
            "redirect_uri": "https://app.example.com/auth/callback",
        }
        values.update(overrides)
        return ProviderConfig(**values)  # type: ignore[arg-type]

    return _make_config


@pytest.fixture
def idp() -> FakeIdP:
    """Return a fake OIDC provider."""
    return FakeIdP()


@pytest.fixture
def provider(idp: FakeIdP, make_config: Callable[..., ProviderConfig]) -> Provider:
    """Return a provider that talks to the fake OIDC provider."""
    return Provider(make_config(), transport=httpx2.MockTransport(idp.handle))


def add_me_route(app: FastAPI | APIRouter) -> None:
    """Add the protected route `/me`, which answers with the user."""

    @app.get("/me")
    async def me(user: Annotated[User, Depends(current_user)]) -> User:
        return user


def make_app(provider: Provider, **session_options: Any) -> FastAPI:
    """Return the application of the tests.

    It has the session cookie, the fastgate routes at `/auth`, a home page, and
    the protected route `/me`.

    Args:
        provider: The provider of the fastgate routes.
        **session_options: The arguments for `add_session_middleware`.
    """
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY, **session_options)
    app.include_router(create_router(provider), prefix="/auth")

    @app.get("/")
    async def home() -> dict[str, str]:
        return {"page": "home"}

    add_me_route(app)
    return app


def open_browser(app: ASGIApp, **options: Any) -> httpx2.AsyncClient:
    """Return an HTTP client for an application, with its own cookies.

    Args:
        app: The application that gets the requests.
        **options: More arguments for `httpx2.AsyncClient`.
    """
    transport = httpx2.ASGITransport(app=app)
    return httpx2.AsyncClient(transport=transport, base_url="https://app.example.com", **options)


@pytest.fixture
def app(provider: Provider) -> FastAPI:
    """Return the application of the tests, with the default session options."""
    return make_app(provider)


@pytest.fixture
def make_browser(idp: FakeIdP, app: FastAPI) -> Callable[[], httpx2.AsyncClient]:
    """Return a function that makes an HTTP client with its own cookies, like a browser.

    The client reaches the application and the fake provider, so it can follow
    the redirects of a full sign-in.
    """

    def _make_browser() -> httpx2.AsyncClient:
        return open_browser(app, mounts={"all://idp.example.com": httpx2.MockTransport(idp.handle)})

    return _make_browser


@pytest.fixture
async def browser(
    make_browser: Callable[[], httpx2.AsyncClient],
) -> AsyncIterator[httpx2.AsyncClient]:
    """Return the browser of the user."""
    async with make_browser() as client:
        yield client


@pytest.fixture
async def other_browser(
    make_browser: Callable[[], httpx2.AsyncClient],
) -> AsyncIterator[httpx2.AsyncClient]:
    """Return a second browser, with no cookies of the first one."""
    async with make_browser() as client:
        yield client


@pytest.fixture
def read_session() -> Callable[[httpx2.Response], dict[str, Any]]:
    """Return a function that reads the session that a response saved in its cookie."""

    def _read_session(response: httpx2.Response) -> dict[str, Any]:
        payload = response.cookies["__Host-fastgate_session"].split(".")[0]
        session: dict[str, Any] = json.loads(base64.b64decode(payload))
        return session

    return _read_session


@pytest.fixture
def read_sign_in() -> Callable[[httpx2.Response], dict[str, Any]]:
    """Return a function that reads the sign-in values that a response saved in their cookie.

    The result has one key, the one of Authlib.
    """

    def _read_sign_in(response: httpx2.Response) -> dict[str, Any]:
        (name,) = (n for n in response.cookies if n.startswith("__Host-fastgate_sign_in_"))
        serializer = URLSafeSerializer(SECRET_KEY, salt="fastgate.sign_in")
        key, values = serializer.loads(response.cookies[name])
        return {key: values}

    return _read_sign_in


@pytest.fixture
def sign_in(idp: FakeIdP, browser: httpx2.AsyncClient) -> SignIn:
    """Return a function that starts a sign-in and returns the callback URL.

    The function calls the sign-in route, then signs the user in at the fake provider.
    """

    async def _sign_in() -> str:
        response = await browser.get("/auth/login")
        return idp.authorize(response.headers["location"])

    return _sign_in


@pytest.fixture
def request_with_session() -> SimpleNamespace:
    """Return a stand-in for a request that has only an empty session."""
    return SimpleNamespace(session={}, scope={})


@pytest.fixture
def set_cookie_of() -> Callable[[FastAPI], Awaitable[str]]:
    """Return a function that gives the `Set-Cookie` header of an application.

    The function adds a route that writes to the session, calls it, and
    returns the header in lower case.
    """

    async def _set_cookie_of(app: FastAPI) -> str:
        @app.get("/write")
        async def write(request: Request) -> None:
            request.session["key"] = "value"

        async with open_browser(app) as c:
            header: str = (await c.get("/write")).headers["set-cookie"].lower()
        return header

    return _set_cookie_of


@pytest.fixture
def example_app(idp: FakeIdP, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    """Return the application of `examples/app.py`, connected to the fake provider.

    The example reads its settings from the environment, as a real deployment does.
    """
    monkeypatch.setenv("FASTGATE_ISSUER", ISSUER)
    monkeypatch.setenv("FASTGATE_CLIENT_ID", "my-client")
    monkeypatch.setenv("FASTGATE_CLIENT_SECRET", "my-secret")
    monkeypatch.setenv("FASTGATE_REDIRECT_URI", "https://app.example.com/auth/callback")
    monkeypatch.setenv("SESSION_SECRET", SECRET_KEY)
    monkeypatch.delenv("SESSION_HTTPS_ONLY", raising=False)
    path = Path(__file__).parent.parent / "examples" / "app.py"
    spec = importlib.util.spec_from_file_location("example_app", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.provider.client.client_kwargs["transport"] = httpx2.MockTransport(idp.handle)
    app: FastAPI = module.app
    return app


@pytest.fixture
async def example_browser(idp: FakeIdP, example_app: FastAPI) -> AsyncIterator[httpx2.AsyncClient]:
    """Return a browser that reaches the example application and the fake provider."""
    async with open_browser(
        example_app, mounts={"all://idp.example.com": httpx2.MockTransport(idp.handle)}
    ) as client:
        yield client
