"""The session cookie of fastgate."""

from typing import Literal

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from fastgate._session import (
    APP_SCOPE_KEY,
    IDLE_TIMEOUT_SCOPE_KEY,
    MAX_AGE_SCOPE_KEY,
    SESSION_LIFETIME,
    end_invalid_session,
    record_activity,
)

SESSION_COOKIE = "fastgate_session"
# The shortest secret key that fastgate accepts, in characters. A visitor
# gets a signed cookie from the sign-in route, and can test guesses of a
# short key against it offline.
_MIN_SECRET_KEY_LENGTH = 32


class _SessionKeeper:
    """An ASGI application that puts the session in order, then calls the next one.

    It runs inside the session middleware, after Starlette read the session
    from the cookie, and before the route. It removes the values of a session
    that ended. With an idle timeout, it also records the activity of the user.
    """

    def __init__(self, app: ASGIApp) -> None:
        """Wrap the next application."""
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """End a session that is not valid, save the time of this request, then continue."""
        end_invalid_session(scope)
        record_activity(scope)
        await self.app(scope, receive, send)


class _SessionMiddleware(SessionMiddleware):
    """Starlette's `SessionMiddleware`, which also tells each request some facts.

    The sign-in needs `max_age` to fix the end of the session. The check of
    the session needs the application, to find its providers, and the idle
    timeout. The values are in the ASGI scope, so a mounted sub-application
    gets them too.
    """

    def __init__(
        self,
        app: ASGIApp,
        secret_key: str,
        session_cookie: str,
        max_age: int,
        same_site: Literal["lax", "strict", "none"],
        https_only: bool,
        idle_timeout: int | None,
    ) -> None:
        """Keep the idle timeout, and give the other options to Starlette.

        Each request goes through `_SessionKeeper`.
        """
        super().__init__(
            _SessionKeeper(app),
            secret_key=secret_key,
            session_cookie=session_cookie,
            max_age=max_age,
            same_site=same_site,
            https_only=https_only,
        )
        self.idle_timeout = idle_timeout

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Put the facts in the scope, then handle the session."""
        scope[MAX_AGE_SCOPE_KEY] = self.max_age
        scope[APP_SCOPE_KEY] = scope.get("app")
        if self.idle_timeout is not None:
            scope[IDLE_TIMEOUT_SCOPE_KEY] = self.idle_timeout
        await super().__call__(scope, receive, send)


def add_session_middleware(
    app: FastAPI,
    *,
    secret_key: str,
    max_age: int = SESSION_LIFETIME,
    idle_timeout: int | None = None,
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
        max_age: The lifetime of the session, in whole seconds, from the
            sign-in. No later request makes it longer. The session ends at most
            8 hours after sign-in, also when `max_age` is longer.
        idle_timeout: The longest time between two requests of a signed-in
            user, in whole seconds. After that time with no request, the user is
            signed out. Each request of a signed-in user then gets a new
            cookie. The default is no idle timeout.
        https_only: Set the `Secure` flag. Turn this off only for local
            development on plain HTTP.

    Raises:
        ValueError: If `secret_key` has fewer than 32 characters, or
            `max_age` or `idle_timeout` is zero or less.
        TypeError: If `max_age` or `idle_timeout` is not an `int`.
        RuntimeError: If the application already has a `SessionMiddleware`.
    """
    if len(secret_key) < _MIN_SECRET_KEY_LENGTH:
        raise ValueError(
            f"secret_key must have {_MIN_SECRET_KEY_LENGTH} or more characters. Make one with: "
            'python -c "import secrets; print(secrets.token_urlsafe(32))"'
        )
    _check_seconds("max_age", max_age)
    if idle_timeout is not None:
        _check_seconds("idle_timeout", idle_timeout)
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
        idle_timeout=idle_timeout,
        same_site="lax",
        https_only=https_only,
    )


def _check_seconds(name: str, value: object) -> None:
    """Check that a time limit is a positive whole number of seconds.

    The code that reads the limits uses only an `int`. Another type, for
    example the `float` of `timedelta.total_seconds()`, would turn the limit
    off with no error. `True` is an `int` for Python, but it is not a time.

    Raises:
        TypeError: If the value is not an `int`.
        ValueError: If the value is zero or less.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(
            f"{name} must be a whole number of seconds (an int), not {type(value).__name__}. "
            f"For example: {name}=int(timedelta(minutes=15).total_seconds())"
        )
    if value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds.")


def _is_session_middleware(middleware: object) -> bool:
    """Tell if a middleware of the application is a `SessionMiddleware`."""
    return isinstance(middleware, type) and issubclass(middleware, SessionMiddleware)
