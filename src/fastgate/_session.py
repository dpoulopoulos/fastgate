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

# How long a user stays signed in, in seconds. The time starts at sign-in and
# does not grow when the user is active.
SESSION_LIFETIME = 8 * 60 * 60

# The application shares the session with fastgate. The key has a prefix, so
# that a value of the application, for example `user`, does not collide.
_KEY = "_fastgate_user"
# The start of the keys where Authlib keeps the values of a sign-in in
# progress, for the client with the name `oidc`. See `fastgate.provider`.
_SIGN_IN_PREFIX = "_state_oidc_"


async def save_user(request: Request, user: User) -> None:
    """Sign the user in. This removes the old session values first.

    The values of the other sign-ins in progress stay, so that a sign-in in
    another tab can still finish. Authlib checks each of them, and refuses one
    that is too old.

    The cookie is signed but not encrypted. Thus it holds only the ID, the
    email, the name, and the expiry time, and no tokens.
    """
    for key in list(request.session):
        if not key.startswith(_SIGN_IN_PREFIX):
            del request.session[key]
    request.session[_KEY] = {**user.model_dump(), "exp": int(time.time()) + SESSION_LIFETIME}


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
