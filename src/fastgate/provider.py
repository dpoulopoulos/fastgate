"""Discovery of one OIDC provider, on top of Authlib."""

import contextlib
import copy
import hashlib
import logging
import time
from collections.abc import Awaitable, Callable
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

import anyio
import httpx2
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.base_client import (
    InvalidTokenError,
    MismatchingIssuerError,
    UnsupportedTokenTypeError,
)
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.integrations.starlette_client import OAuth, OAuthError, StarletteOAuth2App
from joserfc.jwk import JWKRegistry

from fastgate.config import ProviderConfig, is_usable_url

_logger = logging.getLogger("fastgate")

# The start of the name of each Authlib client. The name is in the session
# keys of a sign-in in progress. See `fastgate._session`.
_CLIENT_NAME_PREFIX = "oidc_"
# How long the user has to sign in at the provider, in seconds. After this
# time, the saved `state`, `nonce`, and PKCE verifier are not valid.
_SIGN_IN_STATE_LIFETIME = 600
# How long fastgate uses the discovery document and the signing keys before
# it fetches them again, in seconds. A provider can change its keys and its
# endpoints, and not each change shows in a new key ID.
_CACHE_LIFETIME = 24 * 60 * 60
# How long fastgate waits after a refresh that failed, in seconds. A provider
# that is down then does not get a request for each visitor.
_REFRESH_RETRY_INTERVAL = 60
# The shortest time between two requests for the signing keys that a wrong
# signature causes, in seconds. Authlib has the same limit for an unknown key ID.
_KEYS_RETRY_INTERVAL = 60
# The errors of an ID token check that old signing keys can cause.
_OLD_KEYS_ERRORS = ("bad_signature", "invalid_key_id")
# Keys that Authlib adds to its metadata cache. They are not provider metadata.
_CACHE_KEYS = frozenset({"_loaded_at", "jwks"})
# The ways that fastgate can send the client secret to the token endpoint, in
# order of preference. The first one is the default of the specification.
_TOKEN_AUTH_METHODS = ("client_secret_basic", "client_secret_post")
# The endpoints in the metadata that fastgate uses, or sends the user to.
_ENDPOINTS = ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri")
# The endpoints that a sign-in cannot work without. The UserInfo endpoint is optional.
_REQUIRED_ENDPOINTS = ("authorization_endpoint", "token_endpoint", "jwks_uri")
# The hosts of a provider on this machine. Plain HTTP to them gives no warning.
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# What a call to the provider can raise. All but the first two come from an
# answer that fastgate cannot use, for example a page that is not JSON, a URL
# with a wrong port, or a number in the place of a text. They are general, so
# catch them only around a call to the provider. The log record has the
# traceback, so an error in fastgate itself stays visible.
PROVIDER_ERRORS = (
    AuthlibBaseError,
    httpx2.HTTPError,
    httpx2.InvalidURL,
    ValueError,
    OverflowError,
    KeyError,
    RuntimeError,
    TypeError,
    AttributeError,
)


class RefusedMetadataError(OAuthError):
    """The metadata of the provider is not safe, or does not fit fastgate."""


# The errors for metadata that fastgate refuses. The user did not cause them. A
# visitor can put the same error codes in the callback URL, so use the types.
METADATA_ERRORS = (MismatchingIssuerError, RefusedMetadataError)

# The errors for a token answer that fastgate cannot use for the UserInfo request:
# it has no access token, or one that is not a bearer token or is already too old.
ACCESS_TOKEN_ERRORS = (InvalidTokenError, UnsupportedTokenTypeError)


class _Outcome:
    """The end of a request that many callers share.

    Attributes:
        ended: Set when the request ends.
        answered: True if the request gave a result.
        result: The result of the request.
        error: The error of the request, if it failed.
        traceback: The place of the error.
    """

    def __init__(self) -> None:
        """Create the outcome of a request that has no answer yet."""
        self.ended = anyio.Event()
        self.answered = False
        self.result: Any = None
        self.error: Exception | None = None
        self.traceback: TracebackType | None = None


class _SharedRequest:
    """A request to the provider that is on its way at most one time.

    The first caller sends the request. The callers that come before its end
    wait, and get the same result or the same error. Nothing stays after the
    end, so the next caller sends a new request.

    If the caller that sends the request is cancelled, one of the callers that
    wait sends it again. No task runs in the background, so this works with
    each event loop that anyio supports.
    """

    def __init__(self) -> None:
        """Create the object. No request is on its way."""
        self._outcome: _Outcome | None = None

    @property
    def on_its_way(self) -> bool:
        """Tell if a request has no answer yet."""
        return self._outcome is not None

    async def run(self, send: Callable[[], Awaitable[Any]]) -> Any:
        """Return the result of the request on its way, or of a new one.

        Args:
            send: Sends the request. It must not call `run` of this object,
                because it then waits for itself.

        Raises:
            Exception: The error of `send`, for each caller.
        """
        while (outcome := self._outcome) is not None:
            await outcome.ended.wait()
            if outcome.error is not None:
                # Each `raise` adds to the traceback of the shared error.
                # Start again from the place of the error, so that the log
                # records do not grow with the number of callers.
                raise outcome.error.with_traceback(outcome.traceback)
            if outcome.answered:
                return outcome.result
            # The caller that sent the request was cancelled.
        self._outcome = outcome = _Outcome()
        try:
            outcome.result = await send()
            outcome.answered = True
        except Exception as error:
            outcome.error = error
            outcome.traceback = error.__traceback__
            raise
        finally:
            self._outcome = None
            outcome.ended.set()
        return outcome.result


class _OIDCApp(StarletteOAuth2App):
    """An Authlib client that checks the answers of the provider and adapts to them.

    It refuses an endpoint less secure than the issuer. It also refuses a
    discovery document or a JWK set of the wrong shape, before Authlib keeps it.
    It removes the keys that it cannot read from the JWK set.
    It sends the client secret in a way that the provider accepts. It removes
    a `userinfo` field from the token response.

    Authlib keeps the discovery document and the signing keys until the
    process stops. This client fetches them again after `_CACHE_LIFETIME`.
    """

    # The earliest time of the next refresh, after one that failed.
    _next_refresh = 0.0
    # The time of the last request for the signing keys.
    _keys_requested_at = 0.0
    # The last JWK set that passed the checks of `_keep_keys`.
    _checked_jwk_set: object = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Create the client. This does no network request."""
        super().__init__(*args, **kwargs)
        # The first load of the metadata.
        self._first_load = _SharedRequest()
        # Each request for the signing keys.
        self._keys_request = _SharedRequest()

    async def fetch_access_token(self, *args: Any, **kwargs: Any) -> Any:
        """Fetch the tokens, then remove the `userinfo` field of the provider.

        Authlib puts the validated claims of the ID token in the key
        `userinfo`. A provider must not be able to set that key itself, so
        only a validated ID token can say who the user is.
        """
        token = await super().fetch_access_token(*args, **kwargs)
        token.pop("userinfo", None)
        return token

    async def parse_id_token(self, *args: Any, **kwargs: Any) -> Any:
        """Validate the ID token. If the keys can be old, try one time with new keys.

        A provider can change its signing key and keep the key ID, or use no
        key ID. Then only the wrong signature shows that the keys are old.
        Authlib fetches the keys again only for an unknown key ID.

        If a request for the keys is on its way, this waits for its answer,
        and does not send one more. If that request fails, this checks the
        token with the old keys again. The new keys come from the provider, so a
        token that another person signed stays wrong.

        Raises:
            OAuthError: If the ID token is not valid, also with the new keys.
        """
        try:
            return await super().parse_id_token(*args, **kwargs)
        except OAuthError as error:
            if error.error not in _OLD_KEYS_ERRORS:
                raise
            if self._keys_request.on_its_way:
                with contextlib.suppress(*PROVIDER_ERRORS):
                    await self.fetch_jwk_set(force=True)
            else:
                too_soon = time.time() - self._keys_requested_at < _KEYS_RETRY_INTERVAL
                # For an unknown key ID, Authlib already did what it can.
                if error.error != "bad_signature" or too_soon:
                    raise
                await self.fetch_jwk_set(force=True)
        return await super().parse_id_token(*args, **kwargs)

    def _update_server_metadata(self, metadata: object) -> None:
        """Check the discovery document, keep it, and select the auth method.

        Authlib keeps the document until the process stops. Thus all the
        checks are here, before Authlib keeps it. A document that fastgate
        refuses does not stay, and the next call fetches the document again.

        Raises:
            ValueError: If the document is not a JSON object, it does not
                have an endpoint that fastgate needs, or a value has the
                wrong type.
            OAuthError: If the issuer is not the configured one, the issuer
                uses HTTPS and one of its endpoints does not, or the provider
                accepts no auth method that fastgate supports.
        """
        if not isinstance(metadata, dict):
            raise ValueError("The discovery document of the provider is not a JSON object.")
        _check_endpoints(metadata)
        token_auth_method = _token_auth_method(metadata)
        super()._update_server_metadata(metadata)
        # Authlib adds the new document to the old one. Remove the fields
        # that the provider removed. The signing keys stay until new ones come.
        for name in set(self.server_metadata) - set(metadata) - {"jwks"}:
            del self.server_metadata[name]
        self.client_kwargs["token_endpoint_auth_method"] = token_auth_method

    async def load_server_metadata(self) -> dict[str, Any]:
        """Return the metadata. Fetch it again first, if it is too old.

        If there is no metadata yet, all the callers share one request.

        If the refresh fails, the old metadata and the old signing keys stay
        in use, and the next refresh waits for `_REFRESH_RETRY_INTERVAL`.
        """
        loaded_at = self.server_metadata.get("_loaded_at")
        if loaded_at is None:
            await self._first_load.run(super().load_server_metadata)
            return self.server_metadata
        now = time.time()
        if now - loaded_at >= _CACHE_LIFETIME and now >= self._next_refresh:
            # Set this before the first request, so that only one visitor
            # starts the refresh.
            self._next_refresh = now + _REFRESH_RETRY_INTERVAL
            try:
                await self._refresh()
            except PROVIDER_ERRORS as error:
                _logger.warning(
                    "The refresh of the provider metadata failed. fastgate continues "
                    "with the old metadata and tries again in %d seconds.",
                    _REFRESH_RETRY_INTERVAL,
                    exc_info=error,
                )
        return self.server_metadata

    async def _refresh(self) -> None:
        """Fetch the discovery document again, and then the signing keys.

        Each step replaces the old values only after its checks pass. Thus a
        failure in one step leaves values that work.
        """
        async with self._get_session() as client:
            response = await client.request("GET", self._server_metadata_url, withhold_token=True)
            response.raise_for_status()
            metadata = response.json()
        loaded_at = self.server_metadata["_loaded_at"]
        self._update_server_metadata(metadata)
        if "jwks" not in self.server_metadata:
            return
        try:
            await self.fetch_jwk_set(force=True)
        except BaseException:  # Also a cancelled request of a visitor.
            # The keys are still the old ones. Keep the old time too, so that
            # the next refresh tries again.
            self.server_metadata["_loaded_at"] = loaded_at
            raise

    async def fetch_jwk_set(self, force: bool = False) -> Any:
        """Return the signing keys that fastgate can read. Fetch them first, if needed.

        All the callers that need new keys at the same moment share one request.

        Raises:
            ValueError: If the answer is not a JSON object with a `keys` list,
                or fastgate can read none of the keys.
        """
        # This can start the refresh of the metadata, which calls this method
        # again. Thus it must come before the shared request.
        jwk_set = (await self.load_server_metadata()).get("jwks")
        if jwk_set and not force:
            if jwk_set is self._checked_jwk_set:
                return jwk_set
            # The keys come from a `jwks` field of the discovery document. If
            # they are not usable, the last keys that passed the checks stay.
            # Without such keys, the next call sends a request.
            if self._checked_jwk_set is None:
                del self.server_metadata["jwks"]
            else:
                self.server_metadata["jwks"] = self._checked_jwk_set
            return self._keep_keys(jwk_set)
        return await self._keys_request.run(self._request_keys)

    async def _request_keys(self) -> dict[str, Any]:
        """Send the request for the signing keys, and keep the ones that fastgate can read.

        The method of Authlib loads the metadata first. That can start the
        refresh, which waits for the shared request, and thus for itself. So
        this sends the request without that method.

        Raises:
            ValueError: See `fetch_jwk_set`.
        """
        self._keys_requested_at = time.time()
        async with self._get_session() as client:
            response = await client.request(
                "GET", self.server_metadata["jwks_uri"], withhold_token=True
            )
            response.raise_for_status()
            jwk_set = response.json()
        return self._keep_keys(jwk_set)

    def _keep_keys(self, jwk_set: object) -> dict[str, Any]:
        """Check a JWK set, and keep the keys that fastgate can read.

        The checks run one time for each new set, so the warning about a key
        does not come again at each sign-in. After a wrong set, the keys from
        before stay.

        Raises:
            ValueError: See `fetch_jwk_set`.
        """
        keys = jwk_set.get("keys") if isinstance(jwk_set, dict) else None
        usable = _readable_keys(keys) if isinstance(keys, list) else []
        if not isinstance(jwk_set, dict) or not usable:
            raise ValueError("The JWK set of the provider has no usable keys.")
        checked = {**jwk_set, "keys": usable}
        self.server_metadata["jwks"] = self._checked_jwk_set = checked
        return checked


def _readable_keys(keys: list[object]) -> list[dict[str, Any]]:
    """Return the keys that fastgate can read, and log a warning for each other one.

    joserfc stops the import of a full set at most keys that it cannot read.
    RFC 7517, section 5, says to ignore such a key. An ignored key adds no
    trust: a token that needs it is refused.
    """
    readable = []
    for key in keys:
        if not isinstance(key, dict):
            _logger.warning("Ignored a key of the provider that is not a JSON object.")
            continue
        try:
            JWKRegistry.import_key(key)
        # joserfc raises `JoseError` for most keys, but for example `KeyError`
        # for an unknown curve. Each error means that fastgate cannot use the key.
        except Exception as error:
            _logger.warning(
                "Ignored a key of the provider that fastgate cannot read: kid=%r error=%r",
                key.get("kid"),
                error,
            )
        else:
            readable.append(key)
    return readable


def _check_endpoints(metadata: dict[str, Any]) -> None:
    """Check that no endpoint is less secure than the issuer, and that none is missing.

    The token endpoint gets the client secret, and the UserInfo endpoint gets
    the access token. The user types a password at the authorization endpoint,
    and the signing keys prove who the user is.

    Raises:
        RefusedMetadataError: If the issuer uses HTTPS and an endpoint does not.
        ValueError: If an endpoint that fastgate needs is not there, or an
            endpoint is not a URL that a request can use.
    """
    issuer = str(metadata.get("issuer", ""))
    # `urlsplit` returns the scheme in lower case, so `HTTPS://` is HTTPS too.
    # A local provider for development can use plain HTTP.
    if urlsplit(issuer).scheme == "https":
        for name in _ENDPOINTS:
            url = metadata.get(name)
            if url is not None and urlsplit(str(url)).scheme != "https":
                raise RefusedMetadataError(
                    error="insecure_endpoint",
                    description=f"The {name} {url!r} of issuer {issuer!r} must use HTTPS.",
                )
    for name in _ENDPOINTS:
        url = metadata.get(name)
        if name in _REQUIRED_ENDPOINTS and not url:
            raise ValueError(f"The discovery document of the provider has no {name}.")
        if url is not None and not is_usable_url(url):
            raise ValueError(f"The {name} in the discovery document is not a usable URL.")


def _warn_about_remote_http(issuer: str) -> None:
    """Write a warning if the issuer uses plain HTTP and is not on this machine.

    This is not an error, because a provider for development can have another
    name, for example in a container network.
    """
    parts = urlsplit(issuer)
    if parts.scheme == "http" and parts.hostname not in _LOCAL_HOSTS:
        _logger.warning(
            "The issuer %r uses plain HTTP, and its host is not local. A person on the "
            "network can read the client secret, replace the signing keys, and sign in "
            "as each user. Use an HTTPS issuer.",
            issuer,
        )


def _token_auth_method(metadata: dict[str, Any]) -> str:
    """Return the way to send the client secret to the token endpoint.

    Raises:
        RefusedMetadataError: If the provider lists its methods, and none is supported.
        ValueError: If the methods of the provider are not a list.
    """
    # A provider without the field accepts `client_secret_basic`.
    supported = metadata.get("token_endpoint_auth_methods_supported") or list(_TOKEN_AUTH_METHODS)
    if not isinstance(supported, list):
        raise ValueError("The token endpoint auth methods in the discovery document are no list.")
    for method in _TOKEN_AUTH_METHODS:
        if method in supported:
            return method
    raise RefusedMetadataError(
        error="unsupported_token_auth_method",
        description=(
            f"The provider accepts only the token endpoint auth methods {supported!r}. "
            f"fastgate supports {' and '.join(_TOKEN_AUTH_METHODS)}."
        ),
    )


def _check_token_responses(client: AsyncOAuth2Client) -> None:
    """Let a client check the status of a token response before Authlib reads it.

    Authlib raises the HTTP error only for a 5xx status, or for a body that is
    not a JSON object. A rate limit or a gateway can refuse a request with a
    4xx status and a JSON object that has no `error` field.
    """
    client.register_compliance_hook("access_token_response", _refuse_unnamed_error)


def _refuse_unnamed_error(response: httpx2.Response) -> httpx2.Response:
    """Return the token response. Raise its HTTP error if it names no OAuth error.

    Raises:
        httpx2.HTTPStatusError: If the status is 4xx or 5xx, and the body is not
            a JSON object with an `error` field.
    """
    if response.is_error:
        try:
            content = response.json()
        except ValueError:
            content = None
        if not isinstance(content, dict) or "error" not in content:
            response.raise_for_status()
    return response


class _SharedTransport(httpx2.AsyncBaseTransport):
    """A transport that stays open when an HTTP client closes.

    Authlib makes a new HTTP client for each operation, and closes it after
    that. A closed client also closes its transport. All the operations share
    the transport of the caller, so one of them must not close it for the
    others.
    """

    def __init__(self, transport: httpx2.AsyncBaseTransport) -> None:
        """Wrap the transport of the caller."""
        self._transport = transport

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        """Send the request with the transport of the caller."""
        return await self._transport.handle_async_request(request)

    async def aclose(self) -> None:
        """Do nothing. The caller owns the transport and closes it."""


def _client_name(config: ProviderConfig) -> str:
    """Return the name of the Authlib client for one provider.

    Authlib keeps the values of a sign-in in progress under this name. Each
    provider has its own name, so the callback of one provider cannot use a
    sign-in that started at another one. The name comes from the
    configuration, so it is the same in each worker process.
    """
    identity = f"{config.issuer}\n{config.client_id}".encode()
    return _CLIENT_NAME_PREFIX + hashlib.sha256(identity).hexdigest()[:8]


class Provider:
    """One OIDC provider: its metadata, its signing keys, and its Authlib client.

    Authlib fetches the discovery document and the signing keys on first use.
    It checks that the issuer matches, and it caches both. Callers that need
    one of the two at the same moment share one request.

    The cache is good for 24 hours. After that, fastgate fetches the two
    again at the next sign-in. If that fails, fastgate continues with the old
    values, and tries again after one minute.

    Attributes:
        config: The configuration of the provider.
        client: The Authlib client. The sign-in and callback routes use it.
    """

    def __init__(
        self,
        config: ProviderConfig,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
        timeout: float = 5.0,
    ) -> None:
        """Register the provider with Authlib. This does no network request.

        If the issuer uses plain HTTP, and its host is not `localhost`,
        `127.0.0.1`, or `::1`, this writes a warning to the logger `fastgate`.

        Without a `transport`, this reads the CA certificates of the system
        one time. A new CA certificate thus needs a restart.

        Args:
            config: The configuration of the provider.
            transport: An HTTP transport to use for all requests, for example
                for a private CA, a proxy, or retries. Tests use it to mock the
                provider. fastgate does not close it. You own the transport,
                so close it when the application stops.
            timeout: The limit for each step of a request to the provider, in
                seconds, for example for the connection or the wait for data.
                It is not a limit for the full request or the full sign-in.

        Raises:
            ValueError: If the timeout is not more than zero.
        """
        # `not >` also refuses NaN.
        if not timeout > 0:
            raise ValueError("timeout must be more than zero.")
        _warn_about_remote_http(config.issuer)
        self.config = config
        client_kwargs: dict[str, Any] = {
            "scope": " ".join(config.scopes),
            "redirect_uri": config.redirect_uri,
            "code_challenge_method": "S256",
            # Authlib treats an access token as expired this many seconds
            # before its end. fastgate uses the token immediately and then
            # drops it, so a token that lives for a short time is still good.
            "leeway": 0,
            "timeout": timeout,
        }
        if transport is not None:
            client_kwargs["transport"] = _SharedTransport(transport)
        else:
            # Authlib makes a new HTTP client for each operation, also for the
            # sign-in route when it sends no request. Without this, each
            # client makes a TLS context, and reads the CA certificates from
            # the disk. That blocks all the other requests of the process.
            client_kwargs["verify"] = httpx2.create_ssl_context()
        self.client: StarletteOAuth2App = OAuth().register(
            _client_name(config),
            client_cls=_OIDCApp,
            compliance_fix=_check_token_responses,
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
                the document is not the configured issuer, the issuer uses
                HTTPS and one of its endpoints does not, or the provider
                accepts no auth method that fastgate supports.
            httpx2.HTTPError: If the discovery request fails.
            ValueError: If the discovery document is not a JSON object, or
                it does not have an endpoint that fastgate needs.
        """
        metadata = await self.client.load_server_metadata()
        return {
            key: copy.deepcopy(value) for key, value in metadata.items() if key not in _CACHE_KEYS
        }

    async def signing_keys(self) -> dict[str, Any]:
        """Return the signing keys of the provider.

        Returns:
            A copy of the JWK set from the `jwks_uri` of the provider, without
            the keys that fastgate cannot read.

        Raises:
            authlib.integrations.starlette_client.OAuthError: If the metadata
                is not valid. See `metadata`.
            httpx2.HTTPError: If a request to the provider fails.
            ValueError: If the discovery document or the JWK set has the wrong
                shape, or fastgate can read none of the keys.
        """
        return copy.deepcopy(dict(await self.client.fetch_jwk_set()))
