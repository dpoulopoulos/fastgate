"""Discovery of one OIDC provider, on top of Authlib."""

import copy
from typing import Any
from urllib.parse import urlsplit

import httpx2
from authlib.integrations.starlette_client import OAuth, OAuthError, StarletteOAuth2App

from fastgate.config import ProviderConfig

_CLIENT_NAME = "oidc"
# How long the user has to sign in at the provider, in seconds. After this
# time, the saved `state`, `nonce`, and PKCE verifier are not valid.
_SIGN_IN_STATE_LIFETIME = 600
# Keys that Authlib adds to its metadata cache. They are not provider metadata.
_CACHE_KEYS = frozenset({"_loaded_at", "jwks"})


class _OIDCApp(StarletteOAuth2App):
    """An Authlib client that refuses a `jwks_uri` less secure than the issuer."""

    async def load_server_metadata(self) -> dict[str, Any]:
        """Load the metadata, then check the scheme of its `jwks_uri`.

        Authlib calls this method before each fetch of the signing keys, so the
        check also protects the calls that Authlib makes itself.

        Raises:
            OAuthError: If the issuer uses HTTPS and the `jwks_uri` does not.
        """
        metadata = await super().load_server_metadata()
        issuer = str(metadata.get("issuer", ""))
        jwks_uri = str(metadata.get("jwks_uri", ""))
        # `urlsplit` returns the scheme in lower case, so `HTTPS://` is HTTPS too.
        if urlsplit(issuer).scheme == "https" and jwks_uri and urlsplit(jwks_uri).scheme != "https":
            raise OAuthError(
                error="insecure_jwks_uri",
                description=f"The jwks_uri {jwks_uri!r} of issuer {issuer!r} must use HTTPS.",
            )
        return metadata


class Provider:
    """One OIDC provider: its metadata, its signing keys, and its Authlib client.

    Authlib fetches the discovery document and the signing keys on first use.
    It checks that the issuer matches, and it caches both.

    Attributes:
        config: The configuration of the provider.
        client: The Authlib client. The sign-in and callback routes use it.
    """

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        """Register the provider with Authlib. This does no network request.

        Args:
            config: The configuration of the provider.
            transport: An HTTP transport to use for all requests. Tests use it
                to mock the provider.
        """
        self.config = config
        client_kwargs: dict[str, Any] = {
            "scope": " ".join(config.scopes),
            "redirect_uri": config.redirect_uri,
            "code_challenge_method": "S256",
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self.client: StarletteOAuth2App = OAuth().register(
            _CLIENT_NAME,
            client_cls=_OIDCApp,
            client_id=config.client_id,
            client_secret=config.client_secret.get_secret_value(),
            server_metadata_url=config.discovery_url,
            issuer=config.issuer,
            client_kwargs=client_kwargs,
        )
        self.client.framework.expires_in = _SIGN_IN_STATE_LIFETIME

    async def metadata(self) -> dict[str, Any]:
        """Return the validated metadata of the provider.

        Returns:
            A copy of the discovery document.

        Raises:
            authlib.integrations.starlette_client.OAuthError: If the issuer in
                the document is not the configured issuer, or the issuer uses
                HTTPS and its `jwks_uri` does not.
            httpx2.HTTPError: If the discovery request fails.
        """
        metadata = await self.client.load_server_metadata()
        return {
            key: copy.deepcopy(value) for key, value in metadata.items() if key not in _CACHE_KEYS
        }

    async def signing_keys(self) -> dict[str, Any]:
        """Return the signing keys of the provider.

        Returns:
            A copy of the JWK set from the `jwks_uri` of the provider.

        Raises:
            authlib.integrations.starlette_client.OAuthError: If the metadata
                is not valid. See `metadata`.
            httpx2.HTTPError: If a request to the provider fails.
        """
        return copy.deepcopy(dict(await self.client.fetch_jwk_set()))
