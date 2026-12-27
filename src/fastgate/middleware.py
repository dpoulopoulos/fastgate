"""The session cookie of fastgate."""

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from fastgate._session import SESSION_LIFETIME

SESSION_COOKIE = "fastgate_session"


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

    Args:
        app: The application.
        secret_key: The key that signs the cookie. Keep it secret. A new key
            signs out all the users.
        max_age: The lifetime of the cookie, in seconds, from the sign-in.
            Later requests do not make it longer. The session ends at most
            8 hours after sign-in, also when `max_age` is longer.
        https_only: Set the `Secure` flag. Turn this off only for local
            development on plain HTTP.

    Raises:
        ValueError: If `secret_key` is empty.
    """
    if not secret_key:
        raise ValueError("secret_key must not be empty")
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret_key,
        session_cookie=SESSION_COOKIE,
        max_age=max_age,
        same_site="lax",
        https_only=https_only,
    )
