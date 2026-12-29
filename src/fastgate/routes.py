"""The HTTP routes of fastgate."""

import logging
from collections.abc import Mapping
from typing import Any

import httpx2
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.base_client import MismatchingStateError
from fastapi import APIRouter, HTTPException, Request
from fastapi.routing import APIRoute
from pydantic import ValidationError
from starlette.responses import RedirectResponse
from starlette.types import Receive, Scope, Send

from fastgate._session import (
    CLIENT_ATTRIBUTE,
    clear_user,
    has_sign_in_values,
    has_wrong_sign_in_key,
    is_configured_client,
    save_user,
    sign_in_request,
)
from fastgate.middleware import call_with_sign_ins
from fastgate.provider import ACCESS_TOKEN_ERRORS, METADATA_ERRORS, PROVIDER_ERRORS, Provider
from fastgate.user import User, _without_halves

_logger = logging.getLogger("fastgate")

# The claim of the user that each scope gives. See OpenID Connect Core, section 5.4.
_SCOPE_CLAIMS = {"email": "email", "profile": "name"}

# The fields of `User` that do not have the name of their claim.
_FIELD_CLAIMS = {"id": "sub", "issuer": "iss"}

# The text for a callback from a browser that sent no sign-in values. The text of
# Authlib speaks only of an attack, but the cause is often the configuration.
_NO_SIGN_IN_VALUES = (
    "This browser sent no values of a sign-in in progress. The usual causes: the sign-in "
    "started at a different host than the redirect URI (for example 127.0.0.1 and "
    "localhost), the application uses plain HTTP with https_only=True, or, only with the "
    "SessionMiddleware of Starlette, the sign-in made the session cookie larger than a "
    "browser accepts."
)

# The text for a callback from a browser whose sign-in values have a wrong signature.
_WRONG_KEY = (
    "This browser sent the values of a sign-in in progress, but a different secret key signed "
    "them. All the processes and all the servers of the application need the same secret_key. "
    "Do not make a new key each time the application starts."
)


class _Route(APIRoute):
    """A route of fastgate. Its answer, also the one for an error, saves the sign-in cookies."""

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle the request with the sign-ins in progress in the scope."""
        await call_with_sign_ins(super().handle, scope, receive, send)


def create_router(
    provider: Provider, *, after_login: str = "/", after_logout: str = "/"
) -> APIRouter:
    """Return a router with the fastgate routes for one provider.

    The application must have a cookie session. Add it with
    `add_session_middleware`. The signed-in user lives in its signed cookie.
    The values of each sign-in in progress (`state`, `nonce`, and the PKCE
    verifier) live in a signed cookie of their own.

    Args:
        provider: The OIDC provider that signs the users in.
        after_login: The path that the user goes to after sign-in.
        after_logout: The path that the user goes to after sign-out.

    Returns:
        A router to include in the application, for example with the prefix `/auth`.
    """
    router = APIRouter(route_class=_Route)

    @router.get("/login")
    async def login(request: Request) -> RedirectResponse:
        """Send the user to the provider to sign in.

        Raises:
            HTTPException: With the status 502 if fastgate cannot get valid
                metadata from the provider.
        """
        if not is_configured_client(request, provider.config.issuer, provider.config.client_id):
            # The search for the routes reads how FastAPI keeps them. This
            # record shows a version of FastAPI that keeps them differently, or
            # a wrapper that hides the application with the routes.
            _logger.error(
                "fastgate cannot find its routes in the application, so it cannot check "
                "which provider signed a user in. If it finds the routes of a different "
                "client, it refuses the session."
            )
        try:
            return await provider.client.authorize_redirect(
                sign_in_request(request), provider.config.redirect_uri
            )
        except PROVIDER_ERRORS as error:
            raise _provider_failure(error) from error

    @router.get("/callback")
    async def callback(request: Request) -> RedirectResponse:
        """Receive the user back from the provider and sign them in.

        Authlib checks the `state`, exchanges the code for tokens with the PKCE
        verifier, and validates the ID token: signature, `iss`, `aud`, `exp`,
        `iat`, and `nonce`. It deletes the values of this sign-in.

        Some providers do not put the email and the name in the ID token. Then
        the route gets them from the UserInfo endpoint. It does not keep the
        access token after that.

        Raises:
            HTTPException: With the status 400 if a check fails, or 502 if a
                request to the provider fails, its answer is not usable, or
                fastgate refuses its metadata.
        """
        # Authlib deletes the values, so look before the call.
        sign_in_in_progress = has_sign_in_values(request)
        try:
            token = await provider.client.authorize_access_token(sign_in_request(request))
        except MismatchingStateError as error:
            if has_wrong_sign_in_key(request):
                raise _rejected(400, error.error, _WRONG_KEY) from error
            if sign_in_in_progress:
                raise _provider_failure(error) from error
            raise _rejected(400, error.error, _NO_SIGN_IN_VALUES) from error
        except PROVIDER_ERRORS as error:
            raise _provider_failure(error) from error
        if token.get("userinfo") is None:
            raise _rejected(400, "missing_id_token", "The provider did not return an ID token.")
        try:
            claims = await _with_userinfo_claims(provider, token)
        except PROVIDER_ERRORS as error:
            raise _provider_failure(error) from error
        try:
            user = User.from_claims(claims)
        except ValidationError as error:
            description = _wrong_claims(error)
            raise _rejected(400, "invalid_claim", description) from error
        await save_user(request, user, client_id=provider.config.client_id)
        return RedirectResponse(after_login, status_code=303)

    @router.post("/logout")
    async def logout(request: Request) -> RedirectResponse:
        """Sign the user out of this application.

        The route accepts only `POST`. The cookie is `SameSite=Lax`, so a form
        on another site cannot sign the user out. A form on a different
        subdomain of the same site can. The user stays signed in at the provider.
        """
        await clear_user(request)
        return RedirectResponse(after_logout, status_code=303)

    # `current_user` accepts a session only from a client of the application.
    # It finds the clients through this mark on the route handlers.
    for endpoint in (login, callback, logout):
        setattr(endpoint, CLIENT_ATTRIBUTE, (provider.config.issuer, provider.config.client_id))
    return router


async def _with_userinfo_claims(provider: Provider, token: Mapping[str, Any]) -> dict[str, Any]:
    """Return the ID token claims, with the missing ones from the UserInfo endpoint.

    This makes a request only if the ID token has no email or no name, the
    scope for the claim was requested, and the provider has a UserInfo
    endpoint. A claim of the ID token always wins, because the ID token is
    signed. Authlib checks that the two have the same `sub`.

    `email_verified` describes one email address. Thus it comes from the same
    source as the email.

    Args:
        provider: The OIDC provider.
        token: The token response, with the ID token claims in `userinfo`.
    """
    claims = dict(token["userinfo"])
    missing = [
        claim
        for scope, claim in _SCOPE_CLAIMS.items()
        if scope in provider.config.scopes and claims.get(claim) is None
    ]
    if not missing or not (await provider.client.load_server_metadata()).get("userinfo_endpoint"):
        return claims
    userinfo = await provider.client.userinfo(token=token)
    claims.update({claim: userinfo[claim] for claim in missing if userinfo.get(claim) is not None})
    if "email" in missing and userinfo.get("email") is not None:
        claims["email_verified"] = userinfo.get("email_verified")
    return claims


def _wrong_claims(error: ValidationError) -> str:
    """Return the text that names the claims that `User` refused.

    The text has no value of a claim, because the values are personal data.
    The claims come from the ID token or from the UserInfo endpoint.
    """
    fields = (str(line["loc"][0]) for line in error.errors())
    names = sorted(_FIELD_CLAIMS.get(field, field) for field in fields)
    return f"Claims with the wrong type or an empty value: {', '.join(names)}."


def _provider_failure(error: Exception) -> HTTPException:
    """Return the HTTP error for a failed call to the provider.

    Args:
        error: One of `PROVIDER_ERRORS`.
    """
    if isinstance(error, AuthlibBaseError) and not isinstance(error, ACCESS_TOKEN_ERRORS):
        code, description = error.error or "invalid_request", error.description or ""
        # Wrong metadata is not the fault of the user, so the status is not 400.
        status = 502 if isinstance(error, METADATA_ERRORS) else 400
        return _rejected(status, code, description, cause=error)
    if isinstance(error, httpx2.HTTPError):
        description = "A request to the provider failed."
        return _rejected(502, "provider_unavailable", description, cause=error)
    description = "The provider sent an answer that is not usable."
    return _rejected(502, "invalid_provider_response", description, cause=error)


def _rejected(
    status_code: int, error: str, description: str, *, cause: Exception | None = None
) -> HTTPException:
    """Log a sign-in that fastgate does not accept, and return its HTTP error.

    FastAPI does not log an `HTTPException`, so this is the only record of the
    failure. A visitor can select `error` and `description` in the callback
    URL. Thus the record uses `%r`, and a new line in them cannot start a
    false record. The provider can send a value that JSON cannot hold, so the
    answer has the values as `_as_text` gives them.

    Args:
        status_code: The status of the answer.
        error: The error code.
        description: The text that explains the error.
        cause: The exception behind a 502. The record shows its traceback.
    """
    if status_code >= 500:
        _logger.error("Sign-in failed: error=%r description=%r", error, description, exc_info=cause)
    elif error == "access_denied":
        _logger.info("Sign-in cancelled: error=%r description=%r", error, description)
    else:
        _logger.warning("Sign-in rejected: error=%r description=%r", error, description)
    detail = {"error": _as_text(error), "error_description": _as_text(description)}
    return HTTPException(status_code=status_code, detail=detail)


def _as_text(value: object) -> str:
    """Return the value as text that a JSON answer can hold.

    Authlib gives the error of the provider as it is. It can have half of a
    character, or it can be a number such as infinity.
    """
    return _without_halves(str(value))
