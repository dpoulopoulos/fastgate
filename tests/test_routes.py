"""Tests for the fastgate routes."""

import base64
import hashlib
import json
import logging
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from authlib.integrations.starlette_client import OAuthError
from conftest import (
    ISSUER,
    OTHER_KEY,
    ROTATED_KEY,
    SECRET_KEY,
    SIGNING_KEY,
    Clock,
    FakeIdP,
    SignIn,
    make_app,
    open_browser,
)
from fastapi import FastAPI
from joserfc import jwt
from joserfc.jwk import ECKey, OKPKey, RSAKey

from fastgate import Provider, ProviderConfig, add_session_middleware, create_router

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


async def test_login_sends_the_configured_scopes(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """The redirect asks for the scopes of the configuration, not for the default ones."""
    config = make_config(scopes=("openid", "groups"))
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider)) as c:
        response = await c.get("/auth/login")
    assert parse_qs(urlsplit(response.headers["location"]).query)["scope"] == ["openid groups"]


async def test_login_does_not_send_secrets(browser: httpx2.AsyncClient) -> None:
    """The client secret and the PKCE verifier do not go into the URL."""
    response = await browser.get("/auth/login")
    assert "my-secret" not in response.headers["location"]
    assert "code_verifier" not in response.headers["location"]


async def test_login_saves_the_security_values_in_a_cookie(
    browser: httpx2.AsyncClient, read_sign_in: ReadSession
) -> None:
    """The cookie of the sign-in holds the nonce and the verifier that match the redirect."""
    response = await browser.get("/auth/login")
    params = parse_qs(urlsplit(response.headers["location"]).query)
    sign_in = read_sign_in(response)
    (key,) = sign_in
    assert key.startswith("_state_oidc_")
    assert key.endswith(f"_{params['state'][0]}")
    saved = sign_in[key]
    assert saved["data"]["nonce"] == params["nonce"][0]
    digest = hashlib.sha256(saved["data"]["code_verifier"].encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert challenge == params["code_challenge"][0]


async def test_login_state_expires_in_ten_minutes(
    browser: httpx2.AsyncClient, read_sign_in: ReadSession
) -> None:
    """The saved values are short-lived."""
    response = await browser.get("/auth/login")
    (saved,) = read_sign_in(response).values()
    assert saved["exp"] == pytest.approx(time.time() + 600, abs=5)
    assert "max-age=600;" in response.headers["set-cookie"].lower()


async def test_login_cookie_is_http_only(browser: httpx2.AsyncClient) -> None:
    """JavaScript in the page cannot read the cookie of the sign-in."""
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
    async with open_browser(app) as c:
        with pytest.raises(AssertionError, match="SessionMiddleware"):
            await c.get("/login")


def error_of(response: httpx2.Response) -> str:
    """Return the error code of a rejected callback."""
    error: str = response.json()["detail"]["error"]
    return error


HTML_PAGE = httpx2.Response(200, html="<h1>Maintenance</h1>")


async def test_login_when_the_provider_is_down_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A failed discovery request is not the fault of the user."""
    idp.down = True
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "provider_unavailable"


async def test_login_when_the_connection_fails_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A provider that fastgate cannot connect to gives the same error."""
    idp.unreachable = True
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "provider_unavailable"


async def test_login_with_metadata_that_is_not_json_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A discovery answer that fastgate cannot read has its own error code."""
    idp.responses[idp.discovery_url] = HTML_PAGE
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"


async def test_login_with_metadata_that_is_not_an_object_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A discovery answer of the wrong shape gives the same error as one that is not JSON."""
    idp.responses[idp.discovery_url] = httpx2.Response(200, json=[])
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"


async def test_login_with_metadata_of_another_issuer_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """Wrong metadata is not the fault of the user, so the status is not 400."""
    idp.metadata["issuer"] = "https://evil.example.com"
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "mismatching_issuer"


async def test_login_does_not_send_the_user_to_a_cleartext_endpoint(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """An HTTP authorization endpoint of an HTTPS issuer is refused before the redirect."""
    idp.metadata["authorization_endpoint"] = "http://idp.example.com/authorize"
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "insecure_endpoint"
    assert "location" not in response.headers


async def test_login_with_a_cleartext_token_endpoint_sends_no_secret(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """The sign-in stops at the start, so the client secret never goes to an HTTP URL."""
    idp.metadata["token_endpoint"] = "http://idp.example.com/token"
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "insecure_endpoint"
    assert idp.calls == [idp.discovery_url]
    assert idp.token_requests == []


@pytest.mark.parametrize(
    ("field", "wrong_value", "error"),
    [
        ("token_endpoint", "http://idp.example.com/token", "insecure_endpoint"),
        (
            "token_endpoint_auth_methods_supported",
            ["private_key_jwt"],
            "unsupported_token_auth_method",
        ),
        ("authorization_endpoint", None, "invalid_provider_response"),
        ("token_endpoint", None, "invalid_provider_response"),
        ("jwks_uri", None, "invalid_provider_response"),
    ],
    ids=[
        "cleartext token endpoint",
        "unsupported auth method",
        "no authorization endpoint",
        "no token endpoint",
        "no keys URL",
    ],
)
async def test_sign_in_works_after_the_provider_corrects_its_metadata(
    field: str,
    wrong_value: object,
    error: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
) -> None:
    """A document that fastgate refuses does not stay in the cache."""
    correct = dict(idp.metadata)
    idp.metadata[field] = wrong_value
    if wrong_value is None:
        del idp.metadata[field]
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == error
    idp.metadata = correct
    assert (await browser.get(await sign_in())).status_code == 303
    assert (await browser.get("/me")).status_code == 200


async def test_login_with_an_issuer_that_differs_only_in_a_slash_is_a_bad_gateway(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """The issuer must be exactly the one that the provider publishes.

    With another issuer in the session, `current_user` would refuse each user
    after a sign-in that looked correct.
    """
    config = make_config(issuer=f"{idp.metadata['issuer']}/")
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider)) as c:
        response = await c.get("/auth/login")
    assert idp.calls == [idp.discovery_url]
    assert response.status_code == 502
    assert error_of(response) == "mismatching_issuer"


async def test_failed_login_does_not_start_a_session(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A sign-in that cannot start leaves no cookie."""
    idp.down = True
    await browser.get("/auth/login")
    assert not browser.cookies


async def test_callback_saves_the_user_in_the_session(
    browser: httpx2.AsyncClient, sign_in: SignIn, read_session: ReadSession
) -> None:
    """A valid callback signs the user in, with the claims of the ID token."""
    response = await browser.get(await sign_in())
    saved = read_session(response)["_fastgate_user"]
    assert saved["id"] == "user-1"
    assert saved["email"] == "ada@example.com"
    assert saved["name"] == "Ada Lovelace"


async def test_callback_redirects_to_the_home_page(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """After sign-in, the user goes to `/` by default."""
    response = await browser.get(await sign_in())
    assert response.status_code == 303
    assert response.headers["location"] == "/"


async def test_callback_redirect_can_be_changed(idp: FakeIdP, provider: Provider) -> None:
    """The application selects where the user goes after sign-in."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    app.include_router(create_router(provider, after_login="/dashboard"), prefix="/auth")
    async with open_browser(app) as c:
        url = idp.authorize((await c.get("/auth/login")).headers["location"])
        response = await c.get(url)
    assert response.headers["location"] == "/dashboard"


async def test_callback_sends_the_pkce_verifier_and_the_code(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The token request has the code, the verifier, and the redirect URI."""
    await browser.get(await sign_in())
    (form,) = idp.token_requests
    assert form["grant_type"] == "authorization_code"
    assert form["code"] == "code-1"
    assert form["code_verifier"]
    assert form["redirect_uri"] == "https://app.example.com/auth/callback"


async def test_callback_deletes_the_sign_in_values(
    browser: httpx2.AsyncClient, sign_in: SignIn, read_session: ReadSession
) -> None:
    """The `state`, `nonce`, and verifier leave the cookie after one use."""
    response = await browser.get(await sign_in())
    assert list(read_session(response)) == ["_fastgate_user"]
    assert list(browser.cookies) == ["__Host-fastgate_session"]


async def test_failed_callback_does_not_sign_the_user_in(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A rejected callback leaves no session."""
    idp.claims["aud"] = "another-client"
    await browser.get(await sign_in())
    assert "__Host-fastgate_session" not in browser.cookies


async def test_callback_cannot_be_used_twice(browser: httpx2.AsyncClient, sign_in: SignIn) -> None:
    """A second request with the same code and state is rejected."""
    url = await sign_in()
    await browser.get(url)
    response = await browser.get(url)
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"


async def test_callback_with_a_wrong_state_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A state that this browser did not start is rejected before any token request."""
    await sign_in()
    response = await browser.get("/auth/callback?code=code-1&state=forged")
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"
    assert idp.token_requests == []


async def test_callback_without_a_state_is_rejected(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A callback with no state is rejected."""
    await sign_in()
    response = await browser.get("/auth/callback?code=code-1")
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"


async def test_callback_from_another_browser_is_rejected(app: FastAPI, sign_in: SignIn) -> None:
    """A callback without the cookie of the sign-in is rejected."""
    url = await sign_in()
    async with open_browser(app) as c:
        response = await c.get(url)
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"


@pytest.mark.parametrize(
    ("app_url", "redirect_uri"),
    [
        ("http://127.0.0.1:8000", "http://localhost:8000/auth/callback"),
        ("https://www.example.com", "https://example.com/auth/callback"),
        # The cookie is `Secure`, so the browser does not send it with plain HTTP.
        ("http://app.internal:8000", "http://app.internal:8000/auth/callback"),
    ],
)
async def test_callback_without_the_sign_in_values_gives_the_usual_causes(
    idp: FakeIdP,
    make_config: Callable[..., ProviderConfig],
    caplog: pytest.LogCaptureFixture,
    app_url: str,
    redirect_uri: str,
) -> None:
    """A browser that sends no sign-in values gets a text that helps to find the cause."""
    config = make_config(redirect_uri=redirect_uri)
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider)) as c:
        location = (await c.get(f"{app_url}/auth/login")).headers["location"]
        response = await c.get(idp.authorize(location))
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"
    description = response.json()["detail"]["error_description"]
    assert description == (
        "This browser sent no values of a sign-in in progress. The usual causes: the sign-in "
        "started at a different host than the redirect URI (for example 127.0.0.1 and "
        "localhost), the application uses plain HTTP with https_only=True, or, only with the "
        "SessionMiddleware of Starlette, the sign-in made the session cookie larger than a "
        "browser accepts."
    )
    (record,) = caplog.records
    assert description in record.getMessage()
    assert idp.token_requests == []


async def test_wrong_state_during_a_sign_in_does_not_give_the_usual_causes(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The browser sent the sign-in values, so the host and the cookie are not the cause."""
    await sign_in()
    response = await browser.get("/auth/callback?code=code-1&state=forged")
    assert response.json()["detail"] == {
        "error": "mismatching_state",
        "error_description": "CSRF Warning! State not equal in request and response.",
    }


@pytest.mark.parametrize("second_sign_in", [False, True], ids=["no own sign-in", "own sign-in"])
async def test_sign_in_values_of_a_different_secret_key_name_the_key(
    idp: FakeIdP,
    provider: Provider,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
    second_sign_in: bool,
) -> None:
    """The callback goes to a process that has a different key than the one of the sign-in."""
    second = FastAPI()
    add_session_middleware(second, secret_key="a-different-key-with-more-than-32-characters")
    second.include_router(create_router(provider), prefix="/auth")
    url = await sign_in()
    async with open_browser(second, cookies=browser.cookies) as c:
        if second_sign_in:
            await c.get("/auth/login")
        response = await c.get(url)
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"
    description = response.json()["detail"]["error_description"]
    assert description == (
        "This browser sent the values of a sign-in in progress, but a different secret key "
        "signed them. All the processes and all the servers of the application need the same "
        "secret_key. Do not make a new key each time the application starts."
    )
    (record,) = caplog.records
    assert description in record.getMessage()
    assert idp.token_requests == []


async def test_callback_with_a_provider_error_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """An error from the provider, for example a cancelled sign-in, is reported."""
    await sign_in()
    response = await browser.get(
        "/auth/callback?error=access_denied&error_description=The+user+cancelled"
    )
    assert response.status_code == 400
    assert response.json()["detail"] == {
        "error": "access_denied",
        "error_description": "The user cancelled",
    }
    assert idp.token_requests == []


async def test_callback_accepts_a_sign_in_before_ten_minutes(
    browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A user who takes almost ten minutes at the provider is signed in."""
    url = await sign_in()
    clock.advance(590)
    assert (await browser.get(url)).status_code == 303


async def test_callback_refuses_a_sign_in_after_ten_minutes(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The saved sign-in values are not valid after ten minutes, so the code is not used."""
    url = await sign_in()
    clock.advance(601)
    response = await browser.get(url)
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"
    assert idp.token_requests == []
    assert (await browser.get("/me")).status_code == 401


async def test_two_open_sign_ins_never_have_the_same_code(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The fake provider does not give the code of an open sign-in to a new one."""
    first, second = await sign_in(), await sign_in()
    assert (await browser.get(first)).status_code == 303
    await sign_in()
    assert (await browser.get(second)).status_code == 303


async def test_callback_with_a_wrong_code_is_rejected(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A code that the provider does not accept is rejected."""
    url = (await sign_in()).replace("code-1", "code-forged")
    response = await browser.get(url)
    assert response.status_code == 400
    assert error_of(response) == "invalid_grant"


async def test_callback_refuses_old_sign_in_values_that_the_client_kept(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A client that ignores `Max-Age` cannot finish a sign-in after ten minutes."""
    url = await sign_in()
    # The clock also moves the time of the browser, which then deletes the cookie.
    cookies = "; ".join(f"{name}={value}" for name, value in browser.cookies.items())
    clock.advance(601)
    response = await browser.get(url, headers={"cookie": cookies})
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"
    assert idp.token_requests == []


@pytest.mark.parametrize(
    ("body", "error", "description"),
    [
        (
            rb'{"error": "invalid_grant", "error_description": "Ada \ud83d is too old"}',
            "invalid_grant",
            "Ada \ufffd is too old",
        ),
        (rb'{"error": "invalid_grant \ud83d"}', "invalid_grant \ufffd", ""),
        (rb'{"error": 1e999}', "inf", ""),
    ],
    ids=["half of an emoji in the description", "half of an emoji in the code", "infinity"],
)
async def test_callback_with_a_provider_error_that_json_cannot_hold_is_rejected(
    body: bytes,
    error: str,
    description: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
) -> None:
    """An error of the provider that does not fit in JSON still reaches the user."""
    idp.responses[idp.token_url] = httpx2.Response(400, content=body)
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert response.json()["detail"] == {"error": error, "error_description": description}


async def test_callback_with_half_of_an_emoji_in_the_token_header_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The error text can quote the header of the ID token, which the provider writes."""
    header = base64.urlsafe_b64encode(rb'{"alg":"RS256","kid":"key-\ud83d"}').rstrip(b"=")
    idp.token_response["id_token"] = f"{header.decode()}.e30.c2lnbmF0dXJl"
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert "\ufffd" in response.json()["detail"]["error_description"]


@pytest.mark.parametrize("field", ["expires_in", "expires_at"])
async def test_callback_with_an_infinite_token_lifetime_is_a_bad_gateway(
    field: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A lifetime that is not a finite number is not a server error of the application."""
    body = f'{{"access_token": "access-token-1", "token_type": "Bearer", "{field}": 1e999}}'
    idp.responses[idp.token_url] = httpx2.Response(200, content=body.encode())
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"
    assert [record.levelname for record in caplog.records] == ["ERROR"]


async def test_callback_with_a_bad_signature_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """An ID token signed with a key that is not the provider's is rejected."""
    idp.signing_key = OTHER_KEY
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "bad_signature"


async def test_sign_in_works_after_the_provider_changes_its_signing_key(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """An ID token with an unknown key ID makes fastgate fetch the signing keys again."""
    assert (await browser.get(await sign_in())).status_code == 303
    idp.signing_key = ROTATED_KEY
    idp.jwks = {"keys": [ROTATED_KEY.as_dict(private=False)]}
    assert (await browser.get(await sign_in())).status_code == 303
    assert idp.calls.count(idp.jwks_url) == 2


@pytest.mark.parametrize(
    ("claim", "value", "error"),
    [
        ("iss", "https://evil.example.com", "invalid_claim"),
        ("aud", "another-client", "invalid_claim"),
        ("exp", 1_000_000_000, "expired_token"),
        ("iat", 4_000_000_000, "invalid_claim"),
        ("nonce", "another-nonce", "invalid_claim"),
        ("iss", None, "missing_claim"),
        ("sub", None, "missing_claim"),
        ("aud", None, "missing_claim"),
        ("exp", None, "missing_claim"),
        ("iat", None, "missing_claim"),
        ("nonce", None, "missing_claim"),
    ],
)
async def test_callback_with_a_bad_claim_is_rejected(
    claim: str,
    value: object,
    error: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
) -> None:
    """An ID token with a wrong or missing required claim is rejected."""
    idp.claims[claim] = value
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == error


async def test_sign_in_works_when_the_clock_of_the_provider_is_ahead(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The clocks of two servers are never equal, so a small difference is permitted."""
    idp.claims["iat"] = int(time.time()) + 60
    response = await browser.get(await sign_in())
    assert response.status_code == 303


@pytest.mark.parametrize(
    ("age", "status"), [(60, 303), (5 * 60, 400)], ids=["one minute", "five minutes"]
)
async def test_callback_accepts_an_expired_id_token_only_for_a_short_time(
    age: int, status: int, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A clock difference is permitted, but an old ID token is not."""
    idp.claims["exp"] = int(time.time()) - age
    response = await browser.get(await sign_in())
    assert response.status_code == status


async def test_callback_with_an_algorithm_that_the_provider_does_not_list_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The signature is correct, but the provider says that it does not use RS256."""
    idp.metadata["id_token_signing_alg_values_supported"] = ["ES256"]
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "unsupported_algorithm"


async def test_callback_with_a_token_for_another_authorized_party_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """An ID token with two audiences that was made for the other client is rejected."""
    idp.claims.update(aud=["my-client", "another-client"], azp="another-client")
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "invalid_claim"


async def test_callback_with_two_audiences_and_no_authorized_party_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """Without `azp`, the ID token does not say which of the two clients it is for."""
    idp.claims["aud"] = ["my-client", "another-client"]
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "missing_claim"


@pytest.mark.parametrize("secret", ["a+b", "a%41b", "s\u00e9cret"])
async def test_sign_in_with_special_characters_in_the_client_secret(
    secret: str, idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """The client secret reaches the token endpoint without a change."""
    idp.client_secret = secret
    config = make_config(client_secret=secret)
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider)) as client:
        response = await client.get("/auth/login")
        callback = await client.get(idp.authorize(response.headers["location"]))
    assert callback.status_code == 303


async def test_sign_in_with_a_url_as_the_client_id(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """A colon in the client ID does not split it in the `Authorization` header."""
    config = make_config(client_id="https://app.example.com")
    provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider)) as client:
        response = await client.get("/auth/login")
        callback = await client.get(idp.authorize(response.headers["location"]))
    assert callback.status_code == 303


async def test_callback_with_a_token_that_is_not_a_jwt_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """An ID token that cannot be decoded is rejected."""
    idp.token_response["id_token"] = "not-a-jwt"
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "decode_error"


@pytest.mark.parametrize("algorithms", [["RS256"], ["RS256", "none"], ["none"]])
async def test_callback_with_an_unsigned_token_is_rejected(
    algorithms: list[str], idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """An ID token with the algorithm `none` is rejected, also if the provider lists it."""
    idp.metadata["id_token_signing_alg_values_supported"] = algorithms
    location = (await browser.get("/auth/login")).headers["location"]
    # The token is correct in all but the signature. Without the email and the
    # name, fastgate asks the UserInfo endpoint, which can also refuse the user.
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "user-1",
        "aud": "my-client",
        "exp": now + 300,
        "iat": now,
        "nonce": parse_qs(urlsplit(location).query)["nonce"][0],
        "email": "ada@example.com",
        "name": "Ada Lovelace",
    }
    header, payload = (
        base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=").decode()
        for part in ({"alg": "none"}, claims)
    )
    idp.token_response["id_token"] = f"{header}.{payload}."
    response = await browser.get(idp.authorize(location))
    assert response.status_code == 400
    assert error_of(response) == "unsupported_algorithm"


async def test_callback_without_an_id_token_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A token response with no ID token does not prove who the user is."""
    idp.token_response["id_token"] = None
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "missing_id_token"


async def test_callback_does_not_accept_a_userinfo_field_in_place_of_an_id_token(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """Only a validated ID token proves who the user is, not a field of the token response."""
    idp.token_response.update({"id_token": None, "userinfo": {"sub": "someone-else"}})
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "missing_id_token"
    assert (await browser.get("/me")).status_code == 401
    assert idp.jwks_url not in idp.calls


async def test_callback_ignores_a_userinfo_field_next_to_the_id_token(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The claims of the user come from the ID token only."""
    idp.token_response["userinfo"] = {"sub": "someone-else", "email": "eve@example.com"}
    await browser.get(await sign_in())
    user = (await browser.get("/me")).json()
    assert user["id"] == "user-1"
    assert user["email"] == "ada@example.com"


async def test_callback_when_the_provider_is_down_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A failed request to the provider is not the fault of the user."""
    url = await sign_in()
    idp.down = True
    response = await browser.get(url)
    assert response.status_code == 502
    assert error_of(response) == "provider_unavailable"


async def test_callback_with_a_token_answer_that_is_not_json_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A token answer that fastgate cannot read is not the fault of the user."""
    idp.responses[idp.token_url] = HTML_PAGE
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"


# An error answer in the format of the API of Okta. It has no `error` field.
NO_OAUTH_ERROR = {"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit."}


@pytest.mark.parametrize(
    "answer",
    [
        httpx2.Response(429, json=NO_OAUTH_ERROR),
        httpx2.Response(401, json=NO_OAUTH_ERROR),
        httpx2.Response(429, html="<h1>Too many requests</h1>"),
        httpx2.Response(503, json=NO_OAUTH_ERROR),
    ],
    ids=["429 JSON", "401 JSON", "429 HTML", "503 JSON"],
)
async def test_callback_with_a_refused_token_request_is_a_bad_gateway(
    answer: httpx2.Response,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An error status with no OAuth error is a failed request, and the log has the status."""
    idp.responses[idp.token_url] = answer
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "provider_unavailable"
    (record,) = caplog.records
    assert record.levelno == logging.ERROR
    assert record.exc_info is not None
    cause = record.exc_info[1]
    assert isinstance(cause, httpx2.HTTPStatusError)
    assert cause.response.status_code == answer.status_code


async def test_callback_with_an_oauth_error_and_an_error_status_reports_that_error(
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An OAuth error of the provider stays the error of the sign-in, with any 4xx status."""
    idp.responses[idp.token_url] = httpx2.Response(429, json={"error": "slow_down"})
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "slow_down"
    assert [record.levelname for record in caplog.records] == ["WARNING"]


@pytest.mark.parametrize("status", [302, 307, 308])
async def test_callback_does_not_follow_a_redirect_of_the_token_endpoint(
    status: int, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The code, the PKCE verifier, and the client secret do not go to another URL.

    A 307 or 308 sends the body of the request again, here with no encryption.
    """
    idp.metadata["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    location = {"location": "http://other.example.com/token"}
    idp.responses[idp.token_url] = httpx2.Response(status, headers=location)
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert idp.calls == [idp.discovery_url, idp.token_url]


@pytest.mark.parametrize(
    "answer",
    [
        HTML_PAGE,
        httpx2.Response(200, json=["key-1"]),
        httpx2.Response(200, json={"message": "No keys here"}),
        httpx2.Response(200, json={"keys": None}),
        httpx2.Response(200, json={"keys": []}),
        httpx2.Response(200, json={"keys": ["key-1"]}),
    ],
    ids=["not JSON", "not an object", "no keys field", "null keys", "no keys", "key not an object"],
)
async def test_callback_with_keys_that_cannot_be_read_is_a_bad_gateway(
    answer: httpx2.Response, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A keys answer that fastgate cannot read is not the fault of the user."""
    idp.responses[idp.jwks_url] = answer
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"


@pytest.mark.parametrize("endpoint", ["authorization_endpoint", "token_endpoint", "jwks_uri"])
async def test_login_with_metadata_without_a_necessary_endpoint_is_a_bad_gateway(
    endpoint: str, idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """The sign-in stops before the user goes to a provider that cannot finish it."""
    del idp.metadata[endpoint]
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"
    assert "location" not in response.headers


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("token_endpoint", "https://idp.example.com:port/token"),
        ("jwks_uri", "https://idp.example.com:port/jwks"),
        ("userinfo_endpoint", "https://idp.example.com:port/userinfo"),
        ("token_endpoint_auth_methods_supported", 7),
        ("token_endpoint_auth_methods_supported", "client_secret_basic"),
    ],
    ids=["token port", "keys port", "userinfo port", "methods a number", "methods a text"],
)
async def test_login_with_metadata_that_is_not_usable_is_a_bad_gateway(
    field: str,
    value: object,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A wrong value in the metadata stops the sign-in before the user goes to the provider."""
    idp.metadata[field] = value
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"
    assert "location" not in response.headers
    assert [record.levelname for record in caplog.records] == ["ERROR"]


@pytest.mark.parametrize(
    ("endpoint", "url"),
    [
        ("token_endpoint", "http://127.0.0.1:99999/token"),
        ("jwks_uri", "http://127.0.0.1:99999/jwks"),
        ("token_endpoint", "/token"),
        ("token_endpoint", "http:///token"),
        ("token_endpoint", "ftp://127.0.0.1/token"),
        ("token_endpoint", "http://127.0.0.1:0/token"),
        ("authorization_endpoint", "/authorize"),
        # The HTTP client refuses these two, also with a correct scheme, host, and port.
        ("token_endpoint", "http://999.999.999.999/token"),
        ("token_endpoint", "http://127.0.0.1/\x00token"),
    ],
)
async def test_login_with_an_endpoint_that_no_request_can_use_is_a_bad_gateway(
    endpoint: str, url: str, make_config: Callable[..., ProviderConfig]
) -> None:
    """The sign-in stops before the user goes to the provider, until the document is correct."""
    issuer = "http://127.0.0.1:8080"
    idp = FakeIdP(issuer)
    provider = Provider(make_config(issuer=issuer), transport=httpx2.MockTransport(idp.handle))
    correct = idp.metadata[endpoint]
    idp.metadata[endpoint] = url
    async with open_browser(make_app(provider)) as browser:
        response = await browser.get("/auth/login")
        assert response.status_code == 502
        assert error_of(response) == "invalid_provider_response"
        assert "location" not in response.headers
        idp.metadata[endpoint] = correct
        assert (await browser.get("/auth/login")).status_code == 302


@pytest.mark.parametrize(
    ("token_response", "userinfo_answer"),
    [
        ({"id_token": {"sub": "user-1"}}, None),
        ({"token_type": 7}, None),
        ({}, httpx2.Response(200, json=None)),
        ({}, httpx2.Response(200, json=["user-1"])),
        ({}, httpx2.Response(200, json="user-1")),
    ],
    ids=[
        "ID token an object",
        "token type a number",
        "null UserInfo",
        "UserInfo a list",
        "UserInfo a text",
    ],
)
async def test_callback_with_an_answer_of_the_wrong_type_is_a_bad_gateway(
    token_response: dict[str, Any],
    userinfo_answer: httpx2.Response | None,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An answer with a value of the wrong type is not a server error of the application."""
    idp.claims.update(email=None)
    idp.token_response.update(token_response)
    if userinfo_answer is not None:
        idp.responses[idp.userinfo_url] = userinfo_answer
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"
    assert [record.levelname for record in caplog.records] == ["ERROR"]
    assert (await browser.get("/me")).status_code == 401


@pytest.mark.parametrize(
    "token_response",
    [{"access_token": None}, {"token_type": "DPoP"}, {"expires_in": -1}],
    ids=["no access token", "not a bearer token", "already expired"],
)
async def test_callback_with_an_access_token_that_is_not_usable_is_a_bad_gateway(
    token_response: dict[str, Any],
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Only the UserInfo request needs the access token. The user did not cause the error."""
    idp.claims["email"] = None
    idp.token_response = token_response
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "invalid_provider_response"
    assert [record.levelname for record in caplog.records] == ["ERROR"]
    assert (await browser.get("/me")).status_code == 401


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("sub", 12345),
        ("sub", ""),
        ("email", ["ada@example.com"]),
        ("name", {"first": "Ada"}),
        ("email_verified", "yes"),
        ("email_verified", 1),
    ],
)
async def test_callback_with_a_claim_of_the_wrong_type_is_rejected(
    claim: str, value: object, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A claim that is not text, or an empty subject, does not sign the user in."""
    idp.claims[claim] = value
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "invalid_claim"
    assert "__Host-fastgate_session" not in browser.cookies


@pytest.mark.parametrize(
    ("id_token", "userinfo", "named"),
    [
        ({"email": ["ada@example.com"]}, {}, "email"),
        ({"name": {"first": "Ada"}}, {}, "name"),
        ({"email_verified": 1}, {}, "email_verified"),
        ({"sub": ""}, {}, "sub"),
        ({"name": 7, "email": 7}, {}, "email, name"),
        ({"email": None}, {"email": ["ada@example.com"]}, "email"),
    ],
    ids=["email", "name", "email_verified", "sub", "two claims", "email from UserInfo"],
)
async def test_log_record_of_a_claim_of_the_wrong_type_names_the_claim_only(
    id_token: dict[str, Any],
    userinfo: dict[str, Any],
    named: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The operator sees which claim is wrong, and the log holds no value of a claim."""
    idp.claims.update(id_token)
    idp.userinfo.update(userinfo)
    await browser.get(await sign_in())
    (record,) = caplog.records
    # The full text is fixed, so no value of a claim can be in it.
    assert record.getMessage() == (
        "Sign-in rejected: error='invalid_claim' "
        f"description='Claims with the wrong type or an empty value: {named}.'"
    )
    assert record.exc_info is None


async def test_failed_request_to_the_provider_is_logged_with_its_cause(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, caplog: pytest.LogCaptureFixture
) -> None:
    """The operator sees why the request failed, and the user does not."""
    url = await sign_in()
    idp.down = True
    await browser.get(url)
    (record,) = caplog.records
    assert record.name == "fastgate"
    assert record.levelno == logging.ERROR
    assert "provider_unavailable" in record.getMessage()
    assert record.exc_info is not None
    assert isinstance(record.exc_info[1], httpx2.HTTPStatusError)


async def test_failed_login_is_logged_with_its_cause(
    idp: FakeIdP, browser: httpx2.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    """The sign-in route logs a provider failure too."""
    idp.unreachable = True
    await browser.get("/auth/login")
    (record,) = caplog.records
    assert record.levelno == logging.ERROR
    assert "provider_unavailable" in record.getMessage()
    assert record.exc_info is not None
    assert isinstance(record.exc_info[1], httpx2.ConnectError)


@pytest.mark.parametrize(
    ("change", "error", "cause"),
    [
        (lambda idp: idp.responses.update({idp.discovery_url: HTML_PAGE}), "invalid", ValueError),
        (
            lambda idp: idp.metadata.update(issuer="https://evil.example.com"),
            "mismatching",
            OAuthError,
        ),
    ],
    ids=["answer not usable", "error of Authlib"],
)
async def test_each_bad_gateway_is_logged_with_its_cause(
    change: Callable[[FakeIdP], None],
    error: str,
    cause: type[Exception],
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The record of a 502 has the traceback of the cause, for each type of failure."""
    change(idp)
    assert (await browser.get("/auth/login")).status_code == 502
    (record,) = caplog.records
    assert record.levelno == logging.ERROR
    assert error in record.getMessage()
    assert record.exc_info is not None
    assert isinstance(record.exc_info[1], cause)


@pytest.mark.parametrize(
    ("field", "wrong_value", "error"),
    [
        ("issuer", "https://evil.example.com", "mismatching_issuer"),
        ("token_endpoint", "http://idp.example.com/token", "insecure_endpoint"),
        (
            "token_endpoint_auth_methods_supported",
            ["private_key_jwt"],
            "unsupported_token_auth_method",
        ),
    ],
    ids=["another issuer", "cleartext token endpoint", "unsupported auth method"],
)
async def test_callback_with_refused_metadata_is_a_bad_gateway(
    field: str,
    wrong_value: object,
    error: str,
    idp: FakeIdP,
    make_config: Callable[..., ProviderConfig],
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A process with no metadata yet reads it in the callback. The user did not cause this."""
    url = await sign_in()
    idp.metadata[field] = wrong_value
    provider = Provider(make_config(), transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider), cookies=browser.cookies) as new_process:
        response = await new_process.get(url)
    assert response.status_code == 502
    assert error_of(response) == error
    assert idp.token_requests == []
    (record,) = caplog.records
    assert record.levelno == logging.ERROR
    assert record.exc_info is not None


@pytest.mark.parametrize(
    "error",
    [
        "mismatching_issuer",
        "insecure_endpoint",
        "unsupported_token_auth_method",
        "unsupported_token_type",
        "token_invalid",
    ],
)
async def test_bad_gateway_error_code_in_the_callback_url_is_a_bad_request(
    error: str, browser: httpx2.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    """A visitor selects the code in the URL, so it must not make a 502 or an `ERROR` record."""
    response = await browser.get(f"/auth/callback?error={error}")
    assert response.status_code == 400
    assert error_of(response) == error
    (record,) = caplog.records
    assert record.levelno == logging.WARNING


async def test_rejected_callback_is_logged_as_a_warning(
    browser: httpx2.AsyncClient, sign_in: SignIn, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed security check leaves a record, because it can show an attack."""
    await sign_in()
    await browser.get("/auth/callback?code=code-1&state=forged")
    (record,) = caplog.records
    assert record.name == "fastgate"
    assert record.levelno == logging.WARNING
    assert "mismatching_state" in record.getMessage()


async def test_cancelled_sign_in_is_logged_as_information(
    idp: FakeIdP, browser: httpx2.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    """A user who cancels is normal, so the record is not a warning."""
    caplog.set_level(logging.INFO, logger="fastgate")
    idp.deny = True
    await browser.get("/auth/login", follow_redirects=True)
    (record,) = caplog.records
    assert record.levelno == logging.INFO
    assert "access_denied" in record.getMessage()


async def test_log_record_cannot_be_split_by_text_from_the_url(
    browser: httpx2.AsyncClient, sign_in: SignIn, caplog: pytest.LogCaptureFixture
) -> None:
    """A visitor selects the error text, so a new line in it must not start a false record."""
    await sign_in()
    await browser.get("/auth/callback?error=bad%0AERROR+false+record&error_description=a%0Ab")
    (record,) = caplog.records
    assert "\n" not in record.getMessage()


async def test_log_records_hold_no_secrets(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, caplog: pytest.LogCaptureFixture
) -> None:
    """The client secret, the code, the state, and the tokens stay out of the logs."""
    caplog.set_level(logging.DEBUG, logger="fastgate")
    url = await sign_in()
    state = parse_qs(urlsplit(url).query)["state"][0]
    idp.responses[idp.token_url] = httpx2.Response(400, json={"error": "invalid_client"})
    await browser.get(url)
    idp.responses[idp.token_url] = HTML_PAGE
    await browser.get(await sign_in())
    del idp.responses[idp.token_url]
    idp.claims["aud"] = "another-client"
    await browser.get(await sign_in())
    assert len(caplog.records) == 3
    for secret in ("my-secret", "code-1", state, "access-token-1"):
        assert secret not in caplog.text


async def test_successful_sign_in_is_not_logged(
    browser: httpx2.AsyncClient, sign_in: SignIn, caplog: pytest.LogCaptureFixture
) -> None:
    """Only a failure writes a record."""
    caplog.set_level(logging.DEBUG, logger="fastgate")
    await browser.get(await sign_in())
    assert caplog.records == []


ADA = {
    "id": "user-1",
    "issuer": "https://idp.example.com",
    "email": "ada@example.com",
    "name": "Ada Lovelace",
    "email_verified": None,
}


async def test_callback_gets_the_missing_claims_from_the_userinfo_endpoint(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A provider that sends the email and the name only through UserInfo gives a full user."""
    idp.claims.update(email=None, name=None)
    await browser.get(await sign_in())
    assert (await browser.get("/me")).json() == ADA
    assert idp.calls[-1] == idp.userinfo_url


async def test_callback_does_not_call_userinfo_when_the_id_token_has_the_claims(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A full ID token needs no extra request."""
    await browser.get(await sign_in())
    assert idp.userinfo_url not in idp.calls


async def test_callback_uses_userinfo_only_for_the_missing_claims(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A claim of the ID token wins, because the ID token is signed."""
    idp.claims["name"] = None
    idp.userinfo["email"] = "other@example.com"
    await browser.get(await sign_in())
    assert (await browser.get("/me")).json() == ADA


@pytest.mark.parametrize(
    ("claim", "expected"),
    [(True, True), (False, False), ("true", True), ("false", False), ("True", True), (None, None)],
)
async def test_callback_tells_if_the_email_is_verified(
    claim: object, expected: object, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The application can tell a verified address from one that the user typed in."""
    idp.claims["email_verified"] = claim
    await browser.get(await sign_in())
    assert (await browser.get("/me")).json()["email_verified"] is expected


async def test_callback_gets_email_verified_from_the_source_of_the_email(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """An email from UserInfo is verified only if UserInfo says so."""
    idp.claims.update(email=None, email_verified=True)
    idp.userinfo["email_verified"] = False
    await browser.get(await sign_in())
    user = (await browser.get("/me")).json()
    assert user["email"] == "ada@example.com"
    assert user["email_verified"] is False


async def test_callback_does_not_keep_email_verified_of_the_id_token_for_a_userinfo_email(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """If UserInfo gives the email and does not say that it is verified, nobody said so."""
    idp.claims.update(email=None, email_verified=True)
    await browser.get(await sign_in())
    assert (await browser.get("/me")).json()["email_verified"] is None


async def test_callback_keeps_email_verified_of_the_id_token_for_its_own_email(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """UserInfo cannot change what the signed ID token says about its email."""
    idp.claims.update(name=None, email_verified=False)
    idp.userinfo["email_verified"] = True
    await browser.get(await sign_in())
    assert (await browser.get("/me")).json()["email_verified"] is False


async def test_callback_ignores_email_verified_of_userinfo_without_an_email(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """Without an email, there is no address that `email_verified` can describe."""
    idp.claims["email"] = None
    idp.userinfo.update(email=None, email_verified=True)
    await browser.get(await sign_in())
    user = (await browser.get("/me")).json()
    assert user["email"] is None
    assert user["email_verified"] is None


@pytest.mark.parametrize("source", ["ID token", "UserInfo"])
@pytest.mark.parametrize(
    ("claim", "expected"), [("name", "Ada \ufffd"), ("email", None)], ids=["name", "email"]
)
async def test_callback_signs_in_a_user_with_half_of_an_emoji(
    claim: str,
    expected: str | None,
    source: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
) -> None:
    """A text that UTF-8 cannot hold does not break the routes that return the user."""
    if source == "ID token":
        idp.claims[claim] = "Ada \ud83d"
    else:
        idp.claims[claim] = None
        idp.userinfo[claim] = "Ada \ud83d"
    assert (await browser.get(await sign_in())).status_code == 303
    response = await browser.get("/me")
    assert response.status_code == 200
    assert response.json() == {**ADA, claim: expected}


async def test_callback_rejects_userinfo_of_another_user(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A UserInfo response with a different subject does not sign the user in."""
    idp.claims.update(email=None, name=None)
    idp.userinfo["sub"] = "user-2"
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "invalid_userinfo"
    assert (await browser.get("/me")).status_code == 401


def signed_userinfo(idp: FakeIdP, key: RSAKey, **changes: object) -> httpx2.Response:
    """Return a UserInfo response that is a signed token, and not plain JSON."""
    claims = {
        "iss": idp.issuer,
        "sub": "user-1",
        "aud": "my-client",
        "email": "ada@example.com",
        "email_verified": True,
        **changes,
    }
    content = jwt.encode({"alg": "RS256", "kid": key.kid}, claims, key)
    return httpx2.Response(200, content=content, headers={"content-type": "application/jwt"})


async def test_callback_reads_a_signed_userinfo_response(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """Some providers sign the UserInfo response. The claims are the same."""
    idp.claims["email"] = None
    idp.responses[idp.userinfo_url] = signed_userinfo(idp, SIGNING_KEY)
    assert (await browser.get(await sign_in())).status_code == 303
    assert (await browser.get("/me")).json() == {**ADA, "email_verified": True}


@pytest.mark.parametrize(
    ("key", "changes", "error"),
    [
        (OTHER_KEY, {}, "bad_signature"),
        (SIGNING_KEY, {"iss": "https://evil.example.com"}, "invalid_claim"),
        (SIGNING_KEY, {"aud": "another-client"}, "invalid_claim"),
    ],
    ids=["another key", "another issuer", "another client"],
)
async def test_callback_rejects_a_signed_userinfo_response_that_is_not_valid(
    key: RSAKey,
    changes: dict[str, object],
    error: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
) -> None:
    """A signed response counts only from the provider, and only for this client."""
    idp.claims["email"] = None
    idp.responses[idp.userinfo_url] = signed_userinfo(idp, key, **changes)
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == error
    assert (await browser.get("/me")).status_code == 401


async def test_callback_when_userinfo_fails_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A failed UserInfo request does not sign the user in without the claims."""
    idp.claims.update(email=None, name=None)
    idp.responses[idp.userinfo_url] = httpx2.Response(503)
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert error_of(response) == "provider_unavailable"
    assert (await browser.get("/me")).status_code == 401


async def test_callback_without_a_userinfo_endpoint_signs_in_without_the_claims(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The UserInfo endpoint is optional, so a provider without one still works."""
    del idp.metadata["userinfo_endpoint"]
    idp.claims.update(email=None, name=None)
    await browser.get(await sign_in())
    assert (await browser.get("/me")).json() == {**ADA, "email": None, "name": None}


@pytest.mark.parametrize("claim", ["email", "name"])
async def test_callback_signs_in_a_user_with_a_claim_that_no_source_has(
    claim: str, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A user with no name at the provider can sign in, and the name is `None`."""
    idp.claims[claim] = None
    idp.userinfo[claim] = None
    assert (await browser.get(await sign_in())).status_code == 303
    assert idp.calls[-1] == idp.userinfo_url
    assert (await browser.get("/me")).json() == {**ADA, claim: None}


async def test_callback_does_not_call_userinfo_for_scopes_that_were_not_requested(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """Without the `email` and `profile` scopes, the provider has no claims to give."""
    idp.claims.update(email=None, name=None)
    provider = Provider(make_config(scopes=("openid",)), transport=httpx2.MockTransport(idp.handle))
    async with open_browser(make_app(provider)) as c:
        url = idp.authorize((await c.get("/auth/login")).headers["location"])
        assert (await c.get(url)).status_code == 303
    assert idp.userinfo_url not in idp.calls


async def test_callback_does_not_save_the_access_token(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The access token is only for the UserInfo request, and no cookie holds it."""
    idp.claims.update(email=None, name=None)
    response = await browser.get(await sign_in())
    cookie = response.cookies["__Host-fastgate_session"].split(".")[0]
    assert "access-token-1" not in base64.b64decode(cookie).decode()


@pytest.mark.parametrize("refresh_token", [None, "refresh-token-1"])
@pytest.mark.parametrize("expires_in", [30, 60])
async def test_callback_uses_an_access_token_that_lives_for_a_short_time(
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    expires_in: int,
    refresh_token: str | None,
) -> None:
    """An access token that lives for one minute or less still gets the claims from UserInfo."""
    idp.claims.update(email=None, name=None)
    idp.token_response.update(expires_in=expires_in, refresh_token=refresh_token)
    response = await browser.get(await sign_in())
    assert response.status_code == 303
    assert (await browser.get("/me")).json() == ADA
    assert len(idp.token_requests) == 1


async def test_callback_sends_the_secret_in_the_form_when_the_provider_needs_it(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A provider that lists only `client_secret_post` gets the secret in the form."""
    idp.metadata["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    response = await browser.get(await sign_in())
    assert response.status_code == 303
    (form,) = idp.token_requests
    assert form["client_id"] == "my-client"
    assert form["client_secret"] == "my-secret"
    assert "authorization" not in idp.token_headers[0]


@pytest.mark.parametrize(
    "methods",
    [None, ["client_secret_post", "client_secret_basic"], []],
    ids=["no field", "the two methods", "empty list"],
)
async def test_callback_sends_the_secret_in_the_header_by_default(
    methods: list[str] | None, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """`client_secret_basic` is the default of the specification, so fastgate prefers it."""
    if methods is not None:
        idp.metadata["token_endpoint_auth_methods_supported"] = methods
    response = await browser.get(await sign_in())
    assert response.status_code == 303
    (form,) = idp.token_requests
    assert "client_secret" not in form
    credentials = base64.b64encode(b"my-client:my-secret").decode()
    assert idp.token_headers[0]["authorization"] == f"Basic {credentials}"


async def test_callback_with_a_wrong_client_secret_is_rejected(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """The provider refuses a client with a wrong secret, and the user is not signed in."""
    idp.client_secret = "another-secret"
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert error_of(response) == "invalid_client"
    assert (await browser.get("/me")).status_code == 401


@pytest.mark.parametrize("method", ["client_secret_basic", "client_secret_post"])
async def test_callback_sends_the_secret_only_in_the_way_that_the_provider_accepts(
    method: str, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A provider that accepts one method does not get the secret in the other way."""
    idp.metadata["token_endpoint_auth_methods_supported"] = [method]
    assert (await browser.get(await sign_in())).status_code == 303
    (form,) = idp.token_requests
    assert ("client_secret" in form) == (method == "client_secret_post")
    assert ("authorization" in idp.token_headers[0]) == (method == "client_secret_basic")


async def test_login_with_a_provider_that_needs_another_auth_method_fails_clearly(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A provider that accepts no method of fastgate gives a clear error before the sign-in."""
    idp.metadata["token_endpoint_auth_methods_supported"] = ["private_key_jwt"]
    response = await browser.get("/auth/login")
    assert response.status_code == 502
    assert error_of(response) == "unsupported_token_auth_method"


async def test_two_sign_ins_in_one_browser_both_finish(
    idp: FakeIdP, browser: httpx2.AsyncClient
) -> None:
    """A sign-in that finishes in one tab does not cancel the sign-in of another tab."""
    first = idp.authorize((await browser.get("/auth/login")).headers["location"])
    second = idp.authorize((await browser.get("/auth/login")).headers["location"])
    assert (await browser.get(first)).status_code == 303
    assert (await browser.get(second)).status_code == 303
    assert (await browser.get("/me")).status_code == 200


async def test_callback_of_one_provider_refuses_the_sign_in_of_another(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """A sign-in that starts at one provider cannot finish at the callback of another one."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    for prefix, client_id in (("/one", "client-one"), ("/two", "client-two")):
        config = make_config(
            client_id=client_id, redirect_uri=f"https://app.example.com{prefix}/callback"
        )
        provider = Provider(config, transport=httpx2.MockTransport(idp.handle))
        app.include_router(create_router(provider), prefix=prefix)
    async with open_browser(app) as c:
        callback_url = idp.authorize((await c.get("/one/login")).headers["location"])
        response = await c.get(callback_url.replace("/one/callback", "/two/callback"))
    assert response.status_code == 400
    assert error_of(response) == "mismatching_state"
    assert idp.token_requests == []


async def test_logout_ends_the_session(browser: httpx2.AsyncClient, sign_in: SignIn) -> None:
    """A protected route returns the user after sign-in, and 401 after sign-out."""
    await browser.get(await sign_in())
    assert (await browser.get("/me")).status_code == 200
    await browser.post("/auth/logout")
    assert (await browser.get("/me")).status_code == 401


async def test_logout_cancels_a_sign_in_in_progress(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A callback URL from before the sign-out does not sign the user in."""
    callback = await sign_in()
    await browser.post("/auth/logout")
    assert (await browser.get(callback)).status_code == 400
    assert (await browser.get("/me")).status_code == 401


async def test_logout_deletes_the_cookie(browser: httpx2.AsyncClient, sign_in: SignIn) -> None:
    """The browser does not keep the session cookie after sign-out."""
    await browser.get(await sign_in())
    await browser.post("/auth/logout")
    assert "__Host-fastgate_session" not in browser.cookies


async def test_logout_redirects_to_the_home_page(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """After sign-out, the user goes to `/` by default."""
    await browser.get(await sign_in())
    response = await browser.post("/auth/logout")
    assert response.status_code == 303
    assert response.headers["location"] == "/"


async def test_logout_redirect_can_be_changed(provider: Provider) -> None:
    """The application selects where the user goes after sign-out."""
    app = FastAPI()
    add_session_middleware(app, secret_key=SECRET_KEY)
    app.include_router(create_router(provider, after_logout="/goodbye"), prefix="/auth")
    async with open_browser(app) as c:
        response = await c.post("/auth/logout")
    assert response.headers["location"] == "/goodbye"


async def test_logout_without_a_session_is_not_an_error(browser: httpx2.AsyncClient) -> None:
    """A visitor who is not signed in can call sign-out."""
    assert (await browser.post("/auth/logout")).status_code == 303


async def test_logout_does_not_accept_get(browser: httpx2.AsyncClient, sign_in: SignIn) -> None:
    """A link or an image on another site cannot sign the user out."""
    await browser.get(await sign_in())
    assert (await browser.get("/auth/logout")).status_code == 405
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize(
    "answer",
    [["key-1"], {"error": "server_error"}, {"keys": None}],
    ids=["not an object", "no keys field", "null keys"],
)
async def test_wrong_keys_answer_does_not_stay_in_the_cache(
    answer: object, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """After one wrong answer, the next sign-in fetches the keys again."""
    idp.responses[idp.jwks_url] = httpx2.Response(200, json=answer)
    assert (await browser.get(await sign_in())).status_code == 502
    del idp.responses[idp.jwks_url]
    assert (await browser.get(await sign_in())).status_code == 303


@pytest.mark.parametrize(
    ("key_type", "curve", "algorithm"),
    [(ECKey, "P-256", "ES256"), (OKPKey, "Ed25519", "EdDSA")],
    ids=["ES256", "EdDSA"],
)
# joserfc warns about the name `EdDSA`, which providers still send.
@pytest.mark.filterwarnings("ignore:EdDSA is deprecated")
async def test_sign_in_with_a_key_that_is_not_rsa(
    key_type: type[ECKey] | type[OKPKey],
    curve: str,
    algorithm: str,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
) -> None:
    """A provider that signs with an elliptic curve can sign the user in."""
    parameters = {"use": "sig", "alg": algorithm, "kid": "key-1"}
    idp.use_key(key_type.generate_key(curve, parameters=parameters))
    idp.metadata["id_token_signing_alg_values_supported"] = [algorithm]
    assert (await browser.get(await sign_in())).status_code == 303


async def test_other_cookies_do_not_change_the_cause_of_a_missing_sign_in(
    browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A session and the cookies of other applications are no sign-in values."""
    await browser.get(await sign_in())
    browser.cookies.set("theme", "dark", domain="app.example.com")
    response = await browser.get("/auth/callback?code=code-1&state=forged")
    description = response.json()["detail"]["error_description"]
    assert description.startswith("This browser sent no values of a sign-in in progress.")
