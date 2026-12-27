"""Tests for provider discovery, with a mocked HTTP transport."""

from collections.abc import Callable

import httpx2
import pytest
from authlib.integrations.starlette_client import OAuthError
from conftest import FakeIdP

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


async def test_cleartext_jwks_uri_is_rejected(idp: FakeIdP, provider: Provider) -> None:
    """An HTTPS issuer cannot send us to an HTTP URL for its signing keys."""
    idp.metadata["jwks_uri"] = "http://idp.example.com/jwks"
    with pytest.raises(OAuthError) as error:
        await provider.signing_keys()
    assert error.value.error == "insecure_jwks_uri"
    assert idp.calls == [idp.discovery_url]


async def test_cleartext_jwks_uri_is_rejected_on_the_authlib_path(
    idp: FakeIdP, provider: Provider
) -> None:
    """The check also protects the calls that Authlib makes itself."""
    idp.metadata["jwks_uri"] = "http://idp.example.com/jwks"
    with pytest.raises(OAuthError):
        await provider.client.fetch_jwk_set()
    assert idp.calls == [idp.discovery_url]


async def test_http_issuer_can_use_an_http_jwks_uri(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """A local provider on plain HTTP still works for development."""
    issuer = "http://localhost:8080"
    documents = {
        f"{issuer}/.well-known/openid-configuration": {
            "issuer": issuer,
            "jwks_uri": f"{issuer}/jwks",
        },
        f"{issuer}/jwks": FakeIdP.jwks,
    }
    transport = httpx2.MockTransport(
        lambda request: httpx2.Response(200, json=documents[str(request.url)])
    )
    provider = Provider(make_config(issuer=issuer), transport=transport)
    assert await provider.signing_keys() == FakeIdP.jwks


async def test_cleartext_jwks_uri_check_ignores_the_case_of_the_scheme(
    make_config: Callable[..., ProviderConfig],
) -> None:
    """An issuer written as `HTTPS://` is still an HTTPS issuer."""
    issuer = "HTTPS://idp.example.com"
    calls: list[str] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(str(request.url))
        return httpx2.Response(
            200, json={"issuer": issuer, "jwks_uri": "http://idp.example.com/jwks"}
        )

    provider = Provider(make_config(issuer=issuer), transport=httpx2.MockTransport(handle))
    with pytest.raises(OAuthError) as error:
        await provider.signing_keys()
    assert error.value.error == "insecure_jwks_uri"
    assert len(calls) == 1


async def test_jwks_uri_with_an_uppercase_https_scheme_is_accepted(
    idp: FakeIdP, provider: Provider
) -> None:
    """A `jwks_uri` written as `HTTPS://` is still an HTTPS URL."""
    idp.metadata["jwks_uri"] = "HTTPS://idp.example.com/jwks"
    assert await provider.signing_keys() == idp.jwks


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
