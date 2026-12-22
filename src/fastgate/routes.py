"""The HTTP routes of fastgate."""

from fastapi import APIRouter, Request
from starlette.responses import RedirectResponse

from fastgate.provider import Provider


def create_router(provider: Provider) -> APIRouter:
    """Return a router with the fastgate routes for one provider.

    The application must have Starlette's `SessionMiddleware`. The sign-in
    values (`state`, `nonce`, and the PKCE verifier) live in its signed cookie.

    Args:
        provider: The OIDC provider that signs the users in.

    Returns:
        A router to include in the application, for example with the prefix `/auth`.
    """
    router = APIRouter()

    @router.get("/login")
    async def login(request: Request) -> RedirectResponse:
        """Send the user to the provider to sign in."""
        return await provider.client.authorize_redirect(request, provider.config.redirect_uri)

    return router
