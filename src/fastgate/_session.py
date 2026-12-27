"""The private seam between fastgate and the place where the signed-in user lives.

Today the user lives in the Starlette cookie session. Only the functions in
this module read or write the user there. A database store can replace the
cookie later without a change to the public API. The functions are `async`
for that reason: a database lookup must wait, and a cookie read does not.
"""

import time

from pydantic import ValidationError
from starlette.requests import Request

from fastgate.user import User

# The longest time that a user stays signed in, in seconds. The time starts at
# sign-in and does not grow when the user is active.
SESSION_LIFETIME = 8 * 60 * 60
# Where the session middleware of fastgate puts the `max_age` of its cookie,
# in the ASGI scope of each request.
MAX_AGE_SCOPE_KEY = "fastgate.max_age"

# The application shares the session with fastgate. The key has a prefix, so
# that a value of the application, for example `user`, does not collide.
_KEY = "_fastgate_user"
# The start of the keys where Authlib keeps the values of a sign-in in
# progress, for a client with a name that starts with `oidc_`. See
# `fastgate.provider`.
_SIGN_IN_PREFIX = "_state_oidc_"


async def save_user(request: Request, user: User) -> None:
    """Sign the user in. This removes the old session values first.

    The values of the other sign-ins in progress stay, so that a sign-in in
    another tab can still finish. Authlib checks each of them, and refuses one
    that is too old.

    The cookie is signed but not encrypted. Thus it holds only the fields of
    `User` and the expiry time, and no tokens.

    The expiry time is fixed here, at sign-in. Starlette counts the `max_age`
    of the cookie from the last time that it sent the cookie, and it sends
    the cookie again after each change to the session. Thus `max_age` alone
    does not end the session on time.
    """
    for key in list(request.session):
        if not key.startswith(_SIGN_IN_PREFIX):
            del request.session[key]
    request.session[_KEY] = {**user.model_dump(), "exp": int(time.time()) + _lifetime(request)}


def _lifetime(request: Request) -> int:
    """Return how long a new session lives: the smaller of `max_age` and the fixed limit."""
    max_age = request.scope.get(MAX_AGE_SCOPE_KEY)
    if isinstance(max_age, int):
        return min(max_age, SESSION_LIFETIME)
    return SESSION_LIFETIME


async def load_user(request: Request) -> User | None:
    """Return the signed-in user, or `None` if there is no valid session."""
    saved = request.session.get(_KEY)
    if not isinstance(saved, dict):
        return None
    expires_at = saved.get("exp")
    if not isinstance(expires_at, int) or expires_at < time.time():
        return None
    try:
        return User.model_validate({key: value for key, value in saved.items() if key != "exp"})
    except ValidationError:
        return None


async def clear_user(request: Request) -> None:
    """Sign the user out. This removes all the session values."""
    request.session.clear()
