"""Tests for provider discovery, with a mocked HTTP transport."""

import ssl
from collections.abc import Callable
from typing import Any

import httpcore2
import httpx2
import pytest
from authlib.integrations.starlette_client import OAuthError
from conftest import Clock, FakeIdP, make_app, open_browser

from fastgate import Provider, ProviderConfig

pytestmark = pytest.mark.anyio


async def test_metadata_comes_from_the_discovery_url(idp: FakeIdP, provider: Provider) -> None:
    """The provider metadata is the discovery document."""
    assert await provider.metadata() == idp.metadata


async def test_metadata_is_fetched_only_once(idp: FakeIdP, provider: Provider) -> None:
    """The second call uses the cache."""
    await provider.metadata()
    await provider.metadata()
    assert idp.calls == [idp.discovery_url]


async def test_metadata_with_another_issuer_is_rejected(idp: FakeIdP, provider: Provider) -> None:
    """A discovery document from a different issuer is not trusted."""
    idp.metadata["issuer"] = "https://evil.example.com"
    with pytest.raises(OAuthError) as error:
        await provider.metadata()
    assert error.value.error == "mismatching_issuer"


async def test_discovery_http_error_is_raised(make_config: Callable[..., ProviderConfig]) -> None:
    """A failed discovery request does not return bad metadata."""
    transport = httpx2.MockTransport(lambda request: httpx2.Response(500))
    with pytest.raises(httpx2.HTTPStatusError):
        await Provider(make_config(), transport=transport).metadata()


async def test_signing_keys_come_from_the_jwks_uri(idp: FakeIdP, provider: Provider) -> None:
    """The signing keys are the JWK set of the provider."""
    assert await provider.signing_keys() == idp.jwks


async def test_signing_keys_are_fetched_only_once(idp: FakeIdP, provider: Provider) -> None:
    """The second call uses the cache."""
    await provider.signing_keys()
    await provider.signing_keys()
    assert idp.calls == [idp.discovery_url, idp.jwks_url]


async def test_metadata_does_not_expose_the_cache(idp: FakeIdP, provider: Provider) -> None:
    """A change to the returned metadata does not change the cache."""
    await provider.signing_keys()
    (await provider.metadata())["issuer"] = "https://evil.example.com"
    assert await provider.metadata() == idp.metadata


def test_client_gets_the_config(provider: Provider) -> None:
    """The Authlib client has the client ID, the secret, the scopes, and the redirect URI."""
    client = provider.client
    assert client.client_id == "my-client"
    assert client.client_secret == "my-secret"
    assert client.client_kwargs["scope"] == "openid profile email"
    assert client.client_kwargs["redirect_uri"] == "https://app.example.com/auth/callback"


def test_client_name_is_different_for_each_provider(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """The name is in the session keys, so two providers do not read the values of each other."""
    names = {
        Provider(make_config()).client.name,
        Provider(make_config(issuer="https://other.example.com")).client.name,
        Provider(make_config(client_id="other-client")).client.name,
    }
    assert len(names) == 3
    assert all(name.startswith("oidc_") for name in names)


def test_client_name_is_the_same_in_each_process(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """A sign-in can start in one worker process and finish in another one."""
    assert Provider(make_config()).client.name == Provider(make_config()).client.name
    assert Provider(make_config()).client.name == "oidc_7cefe524"


def test_client_uses_pkce_with_s256(provider: Provider) -> None:
    """The sign-in request carries a PKCE challenge made with SHA-256."""
    assert provider.client.client_kwargs["code_challenge_method"] == "S256"


async def test_metadata_does_not_expose_nested_cache_values(
    idp: FakeIdP, provider: Provider
) -> None:
    """A change inside the returned metadata does not change the cache."""
    idp.metadata["scopes_supported"] = ["openid", "email"]
    (await provider.metadata())["scopes_supported"].clear()
    assert (await provider.metadata())["scopes_supported"] == ["openid", "email"]


async def test_signing_keys_do_not_expose_the_cache(idp: FakeIdP, provider: Provider) -> None:
    """A change inside the returned keys does not change the cache."""
    (await provider.signing_keys())["keys"].clear()
    assert await provider.signing_keys() == idp.jwks


@pytest.mark.parametrize(
    "endpoint", ["authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"]
)
async def test_cleartext_endpoint_is_rejected(
    idp: FakeIdP, provider: Provider, endpoint: str
) -> None:
    """An HTTPS issuer cannot send us, or the user, to an HTTP URL."""
    idp.metadata[endpoint] = idp.metadata[endpoint].replace("https://", "http://")
    with pytest.raises(OAuthError) as error:
        await provider.metadata()
    assert error.value.error == "insecure_endpoint"
    assert endpoint in error.value.description
    assert idp.calls == [idp.discovery_url]


async def test_cleartext_jwks_uri_is_rejected_on_the_authlib_path(
    idp: FakeIdP, provider: Provider
) -> None:
    """The check also protects the calls that Authlib makes itself."""
    idp.metadata["jwks_uri"] = "http://idp.example.com/jwks"
    with pytest.raises(OAuthError):
        await provider.client.fetch_jwk_set()
    assert idp.calls == [idp.discovery_url]


async def test_endpoint_that_is_not_text_is_rejected(idp: FakeIdP, provider: Provider) -> None:
    """A value of the wrong type cannot pass the check."""
    idp.metadata["token_endpoint"] = ["http://idp.example.com/token"]
    with pytest.raises(OAuthError) as error:
        await provider.metadata()
    assert error.value.error == "insecure_endpoint"


async def test_metadata_without_optional_endpoints_is_accepted(
    idp: FakeIdP, provider: Provider
) -> None:
    """The check does not need an endpoint that the provider does not have."""
    del idp.metadata["userinfo_endpoint"]
    assert "userinfo_endpoint" not in await provider.metadata()


async def test_http_issuer_can_use_http_endpoints(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """A local provider on plain HTTP still works for development."""
    issuer = "http://localhost:8080"
    documents = {
        f"{issuer}/.well-known/openid-configuration": {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "jwks_uri": f"{issuer}/jwks",
        },
        f"{issuer}/jwks": FakeIdP.jwks,
    }
    transport = httpx2.MockTransport(
        lambda request: httpx2.Response(200, json=documents[str(request.url)])
    )
    provider = Provider(make_config(issuer=issuer), transport=transport)
    assert await provider.signing_keys() == FakeIdP.jwks


async def test_cleartext_endpoint_check_ignores_the_case_of_the_scheme(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """An issuer written as `HTTPS://` is still an HTTPS issuer."""
    issuer = "HTTPS://idp.example.com"
    calls: list[str] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(str(request.url))
        return httpx2.Response(
            200,
            json={
                "issuer": issuer,
                "authorization_endpoint": "https://idp.example.com/authorize",
                "token_endpoint": "https://idp.example.com/token",
                "jwks_uri": "http://idp.example.com/jwks",
            },
        )

    provider = Provider(make_config(issuer=issuer), transport=httpx2.MockTransport(handle))
    with pytest.raises(OAuthError) as error:
        await provider.signing_keys()
    assert error.value.error == "insecure_endpoint"
    assert len(calls) == 1


async def test_jwks_uri_with_an_uppercase_https_scheme_is_accepted(
    idp: FakeIdP, provider: Provider
) -> None:
    """A `jwks_uri` written as `HTTPS://` is still an HTTPS URL."""
    idp.metadata["jwks_uri"] = "HTTPS://idp.example.com/jwks"
    assert await provider.signing_keys() == idp.jwks


@pytest.mark.parametrize(
    "issuer",
    [
        "http://idp.example.com/realms/prod",
        "HTTP://idp.example.com",
        "http://keycloak:8080",
        "http://localhost.example.com",
        "http://localhost@idp.example.com",
    ],
)
def test_remote_http_issuer_gives_a_warning(
    make_config: Callable[..., ProviderConfig], caplog: pytest.LogCaptureFixture, issuer: str
) -> None:
    """The client secret and the signing keys of this provider are not protected."""
    Provider(make_config(issuer=issuer))
    [record] = caplog.records
    assert record.name == "fastgate"
    assert record.levelname == "WARNING"
    assert issuer in record.getMessage()


@pytest.mark.parametrize(
    "issuer",
    [
        "https://idp.example.com",
        "http://localhost:8080",
        "http://LOCALHOST/realms/dev",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ],
)
def test_local_or_https_issuer_gives_no_warning(
    make_config: Callable[..., ProviderConfig], caplog: pytest.LogCaptureFixture, issuer: str
) -> None:
    """A local provider for development can use plain HTTP."""
    Provider(make_config(issuer=issuer))
    assert caplog.records == []


def test_sign_in_state_lives_for_ten_minutes(provider: Provider) -> None:
    """The `state`, `nonce`, and PKCE verifier expire soon after the redirect."""
    assert provider.client.framework.expires_in == 600


async def test_signing_keys_of_the_wrong_shape_are_not_cached(
    idp: FakeIdP, provider: Provider
) -> None:
    """After an answer with no keys, the next call fetches the keys again."""
    idp.responses[idp.jwks_url] = httpx2.Response(200, json={"keys": []})
    with pytest.raises(ValueError, match="no usable keys"):
        await provider.signing_keys()
    del idp.responses[idp.jwks_url]
    assert await provider.signing_keys() == idp.jwks


@pytest.mark.parametrize(
    ("field", "wrong_value"),
    [
        ("token_endpoint", "http://idp.example.com/token"),
        ("token_endpoint_auth_methods_supported", ["private_key_jwt"]),
        ("authorization_endpoint", None),
        ("token_endpoint", ""),
        ("jwks_uri", 7),
    ],
    ids=["cleartext", "auth method", "null endpoint", "empty endpoint", "endpoint not text"],
)
async def test_refused_metadata_is_not_cached(
    field: str, wrong_value: object, idp: FakeIdP, provider: Provider
) -> None:
    """After a document that fastgate refuses, the next call fetches the document again."""
    correct = dict(idp.metadata)
    idp.metadata[field] = wrong_value
    with pytest.raises((OAuthError, ValueError)):
        await provider.metadata()
    idp.metadata = correct
    assert await provider.metadata() == correct
    assert idp.calls == [idp.discovery_url, idp.discovery_url]


async def test_metadata_without_a_necessary_endpoint_names_the_endpoint(
    idp: FakeIdP, provider: Provider
) -> None:
    """The error says which endpoint the document does not have."""
    del idp.metadata["token_endpoint"]
    with pytest.raises(ValueError, match="token_endpoint"):
        await provider.metadata()


@pytest.mark.parametrize("document", [b"[]", b"1", b"null"])
async def test_metadata_that_is_not_a_json_object_is_rejected(
    document: bytes, idp: FakeIdP, provider: Provider
) -> None:
    """A discovery document of another JSON type gives the documented error."""
    idp.responses[idp.discovery_url] = httpx2.Response(200, content=document)
    with pytest.raises(ValueError, match="not a JSON object"):
        await provider.metadata()


class ClosableTransport(httpx2.AsyncBaseTransport):
    """A transport that refuses requests after it is closed, as a real transport does.

    Attributes:
        closed: True after a call to `aclose`.
    """

    def __init__(self, idp: FakeIdP) -> None:
        """Create an open transport to the fake provider."""
        self._inner = httpx2.MockTransport(idp.handle)
        self.closed = False

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        """Answer the request, or fail if the transport is closed."""
        if self.closed:
            raise httpx2.ReadError("The transport is closed.", request=request)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        """Close the transport."""
        self.closed = True


async def test_provider_does_not_close_the_transport_of_the_caller(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """Authlib closes its HTTP client after each operation, but the transport stays open.

    One transport serves all the sign-ins. If one operation closed it, it
    would break the requests of the other users.
    """
    transport = ClosableTransport(idp)
    provider = Provider(make_config(), transport=transport)
    await provider.metadata()
    assert not transport.closed
    assert await provider.signing_keys() == idp.jwks


async def test_two_sign_ins_can_share_one_transport(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """A second user who opens the sign-in route does not break the sign-in of the first."""
    provider = Provider(make_config(), transport=ClosableTransport(idp))
    app = make_app(provider)
    async with open_browser(app) as first, open_browser(app) as second:
        first_url = idp.authorize((await first.get("/auth/login")).headers["location"])
        second_url = idp.authorize((await second.get("/auth/login")).headers["location"])
        assert (await first.get(first_url)).status_code == 303
        assert (await second.get(second_url)).status_code == 303


async def test_login_makes_no_new_tls_context(
    idp: FakeIdP, make_config: Callable[..., ProviderConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A TLS context reads the CA certificates from the disk, which blocks the other requests."""
    provider = Provider(make_config())
    # Put the metadata in the cache, so that the sign-in route sends no request.
    provider.client._update_server_metadata(dict(idp.metadata))
    app = make_app(provider)
    made: list[ssl.SSLContext] = []
    make_context = httpcore2.default_ssl_context

    def count_context(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        made.append(make_context(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(httpcore2, "default_ssl_context", count_context)
    async with open_browser(app) as c:
        for _ in range(3):
            assert (await c.get("/auth/login")).status_code == 302
    assert made == []


def test_provider_makes_its_tls_context_one_time(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """Without a transport of the caller, all the HTTP clients share one TLS context."""
    provider = Provider(make_config())
    assert isinstance(provider.client.client_kwargs["verify"], ssl.SSLContext)


def test_provider_makes_no_tls_context_for_the_transport_of_the_caller(provider: Provider) -> None:
    """The transport of the caller has its own TLS settings."""
    assert "verify" not in provider.client.client_kwargs


@pytest.mark.parametrize(("options", "seconds"), [({}, 5.0), ({"timeout": 30}, 30)])
async def test_each_request_to_the_provider_has_the_timeout(
    idp: FakeIdP,
    make_config: Callable[..., ProviderConfig],
    clock: Clock,
    options: dict[str, Any],
    seconds: float,
) -> None:
    """The discovery, token, key, and UserInfo requests have the limit, also at a refresh."""
    requests: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return idp.handle(request)

    # Without an email in the ID token, fastgate asks the UserInfo endpoint.
    idp.claims = {"email": None}
    provider = Provider(make_config(), transport=httpx2.MockTransport(handle), **options)
    async with open_browser(make_app(provider)) as browser:
        login = await browser.get("/auth/login")
        response = await browser.get(idp.authorize(login.headers["location"]))
        assert response.status_code == 303
        clock.advance(24 * 60 * 60)
        await browser.get("/auth/login")
    assert [str(request.url) for request in requests] == [
        idp.discovery_url,
        idp.token_url,
        idp.jwks_url,
        idp.userinfo_url,
        idp.discovery_url,
        idp.jwks_url,
    ]
    limits = dict.fromkeys(["connect", "read", "write", "pool"], seconds)
    assert [request.extensions["timeout"] for request in requests] == [limits] * len(requests)


@pytest.mark.parametrize("timeout", [0, -1.0, float("nan")])
def test_timeout_that_is_not_more_than_zero_is_refused(
    make_config: Callable[..., ProviderConfig], timeout: float
) -> None:
    """With such a limit, each request to the provider would fail."""
    with pytest.raises(ValueError, match="timeout"):
        Provider(make_config(), timeout=timeout)
