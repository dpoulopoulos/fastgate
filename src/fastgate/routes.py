"""The HTTP routes of fastgate."""

import httpx2
from authlib.common.errors import AuthlibBaseError
from fastapi import APIRouter, HTTPException, Request
from starlette.responses import RedirectResponse

from fastgate._session import clear_user, save_user
from fastgate.provider import Provider
from fastgate.user import User


def create_router(
    provider: Provider, *, after_login: str = "/", after_logout: str = "/"
) -> APIRouter:
    """Return a router with the fastgate routes for one provider.

    The application must have a cookie session. Add it with
    `add_session_middleware`. The sign-in values (`state`, `nonce`, and the
    PKCE verifier) and the signed-in user live in its signed cookie.

    Args:
        provider: The OIDC provider that signs the users in.
        after_login: The path that the user goes to after sign-in.
        after_logout: The path that the user goes to after sign-out.

    Returns:
        A router to include in the application, for example with the prefix `/auth`.
    """
    router = APIRouter()

    @router.get("/login")
    async def login(request: Request) -> RedirectResponse:
        """Send the user to the provider to sign in."""
        return await provider.client.authorize_redirect(request, provider.config.redirect_uri)

    @router.get("/callback")
    async def callback(request: Request) -> RedirectResponse:
        """Receive the user back from the provider and sign them in.

        Authlib checks the `state`, exchanges the code for tokens with the PKCE
        verifier, and validates the ID token: signature, `iss`, `aud`, `exp`,
        `iat`, and `nonce`. It deletes the sign-in values from the session.

        Raises:
            HTTPException: With the status 400 if a check fails, or 502 if a
                request to the provider fails.
        """
        try:
            token = await provider.client.authorize_access_token(request)
        except AuthlibBaseError as error:
            raise _rejected(
                400, error.error or "invalid_request", error.description or ""
            ) from error
        except httpx2.HTTPError as error:
            raise _rejected(
                502, "provider_unavailable", "A request to the provider failed."
            ) from error
        claims = token.get("userinfo")
        if claims is None:
            raise _rejected(400, "missing_id_token", "The provider did not return an ID token.")
        await save_user(request, User.from_claims(claims))
        return RedirectResponse(after_login, status_code=303)

    @router.post("/logout")
    async def logout(request: Request) -> RedirectResponse:
        """Sign the user out of this application.

        The route accepts only `POST`. The cookie is `SameSite=Lax`, so another
        site cannot sign the user out. The user stays signed in at the provider.
        """
        await clear_user(request)
        return RedirectResponse(after_logout, status_code=303)

    return router


def _rejected(status_code: int, error: str, description: str) -> HTTPException:
    """Return the HTTP error for a callback that fastgate does not accept."""
    detail = {"error": error, "error_description": description}
    return HTTPException(status_code=status_code, detail=detail)
