"""The session cookie of fastgate."""

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import Receive, Scope, Send

from fastgate._session import APP_SCOPE_KEY, MAX_AGE_SCOPE_KEY, SESSION_LIFETIME

SESSION_COOKIE = "fastgate_session"
# The shortest secret key that fastgate accepts, in characters. A visitor
# gets a signed cookie from the sign-in route, and can test guesses of a
# short key against it offline.
_MIN_SECRET_KEY_LENGTH = 32


class _SessionMiddleware(SessionMiddleware):
    """Starlette's `SessionMiddleware`, which also tells each request two facts.

    The sign-in needs `max_age` to fix the end of the session. The check of
    the session needs the application, to find its providers. Both values
    are in the ASGI scope, so a mounted sub-application gets them too.
    """

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Put `max_age` and the application in the scope, then handle the session."""
        scope[MAX_AGE_SCOPE_KEY] = self.max_age
        scope[APP_SCOPE_KEY] = scope.get("app")
        await super().__call__(scope, receive, send)


def add_session_middleware(
    app: FastAPI,
    *,
    secret_key: str,
    max_age: int = SESSION_LIFETIME,
    https_only: bool = True,
) -> None:
    """Add Starlette's `SessionMiddleware` to the application, with safe defaults.

    The cookie is signed, `HttpOnly`, `Secure`, and `SameSite=Lax`. It holds
    the sign-in values and the signed-in user.

    Starlette has only one session for each request. The application shares
    it with fastgate, so it must not add a `SessionMiddleware` of its own.

    Args:
        app: The application.
        secret_key: The key that signs the cookie, with 32 or more characters.
            Keep it secret. A new key signs out all the users.
        max_age: The lifetime of the session, in seconds, from the sign-in.
            No later request makes it longer. The session ends at most
            8 hours after sign-in, also when `max_age` is longer.
        https_only: Set the `Secure` flag. Turn this off only for local
            development on plain HTTP.

    Raises:
        ValueError: If `secret_key` has fewer than 32 characters.
        RuntimeError: If the application already has a `SessionMiddleware`.
    """
    if len(secret_key) < _MIN_SECRET_KEY_LENGTH:
        raise ValueError(
            f"secret_key must have {_MIN_SECRET_KEY_LENGTH} or more characters. Make one with: "
            'python -c "import secrets; print(secrets.token_urlsafe(32))"'
        )
    if any(_is_session_middleware(middleware.cls) for middleware in app.user_middleware):
        raise RuntimeError(
            "The application already has a SessionMiddleware. Starlette has only one session "
            "for each request, so use only add_session_middleware and keep your own values in "
            "request.session."
        )
    app.add_middleware(
        _SessionMiddleware,
        secret_key=secret_key,
        session_cookie=SESSION_COOKIE,
        max_age=max_age,
        same_site="lax",
        https_only=https_only,
    )


def _is_session_middleware(middleware: object) -> bool:
    """Tell if a middleware of the application is a `SessionMiddleware`."""
    return isinstance(middleware, type) and issubclass(middleware, SessionMiddleware)
