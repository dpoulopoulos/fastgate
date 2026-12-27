"""The private seam between fastgate and the place where the signed-in user lives.

Today the user lives in the Starlette cookie session. Only the functions in
this module read or write the user there. A database store can replace the
cookie later without a change to the public API. The functions are `async`
for that reason: a database lookup must wait, and a cookie read does not.
"""

import time
from collections.abc import Iterable, Iterator

from pydantic import ValidationError
from starlette.requests import HTTPConnection, Request
from starlette.types import Scope

from fastgate.user import User

# The longest time that a user stays signed in, in seconds. The time starts at
# sign-in and does not grow when the user is active.
SESSION_LIFETIME = 8 * 60 * 60
# Where the session middleware of fastgate puts the `max_age` of its cookie,
# in the ASGI scope of each request.
MAX_AGE_SCOPE_KEY = "fastgate.max_age"
# Where the session middleware of fastgate puts its idle timeout, in the ASGI
# scope of each request. Without an idle timeout, the key is not there.
IDLE_TIMEOUT_SCOPE_KEY = "fastgate.idle_timeout"
# Where the session middleware of fastgate puts the application that it
# belongs to. A mounted sub-application has a different `scope["app"]`.
APP_SCOPE_KEY = "fastgate.app"
# The attribute of each fastgate route handler that holds the issuer of its
# provider. `load_user` finds the configured issuers through it.
ISSUER_ATTRIBUTE = "_fastgate_issuer"

# The application shares the session with fastgate. The key has a prefix, so
# that a value of the application, for example `user`, does not collide.
_KEY = "_fastgate_user"
# The values that fastgate saves with the user: the end of the session, and
# the time of the last request. They are not fields of `User`.
_EXPIRES_AT = "exp"
_LAST_SEEN = "seen"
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
    `User`, the expiry time, and the time of the last request, and no tokens.

    The expiry time is fixed here, at sign-in. Starlette counts the `max_age`
    of the cookie from the last time that it sent the cookie, and it sends
    the cookie again after each change to the session. Thus `max_age` alone
    does not end the session on time.

    With an idle timeout, the sign-in is the first activity of the user.
    """
    _remove_values(request.session)
    now = int(time.time())
    saved = {**user.model_dump(), _EXPIRES_AT: now + _lifetime(request)}
    if _idle_timeout(request.scope) is not None:
        saved[_LAST_SEEN] = now
    request.session[_KEY] = saved


def _remove_values(session: dict[str, object]) -> None:
    """Remove the user and the values of the application. Keep the sign-ins in progress."""
    for key in list(session):
        if not key.startswith(_SIGN_IN_PREFIX):
            del session[key]


def _lifetime(request: Request) -> int:
    """Return how long a new session lives: the smaller of `max_age` and the fixed limit."""
    max_age = request.scope.get(MAX_AGE_SCOPE_KEY)
    if isinstance(max_age, int):
        return min(max_age, SESSION_LIFETIME)
    return SESSION_LIFETIME


def _idle_timeout(scope: Scope) -> int | None:
    """Return the idle timeout of the application in seconds, or `None` if it has none."""
    idle_timeout = scope.get(IDLE_TIMEOUT_SCOPE_KEY)
    return idle_timeout if isinstance(idle_timeout, int) else None


def _is_live(saved: dict[str, object], scope: Scope) -> bool:
    """Tell if a saved session is before its fixed end, and inside the idle timeout.

    With an idle timeout, a session without the time of the last request is
    not live. It comes from a sign-in before the idle timeout was set, so it
    cannot show that the user is active.
    """
    now = time.time()
    expires_at = saved.get(_EXPIRES_AT)
    if not isinstance(expires_at, int) or expires_at < now:
        return False
    idle_timeout = _idle_timeout(scope)
    if idle_timeout is None:
        return True
    last_seen = saved.get(_LAST_SEEN)
    return isinstance(last_seen, int) and last_seen + idle_timeout >= now


def record_activity(scope: Scope) -> None:
    """Save the time of this request in the session of a signed-in user.

    The session middleware calls this for each request, if the application
    has an idle timeout. A session that ended does not start again. The
    fixed end of the session does not move.
    """
    session = scope.get("session")
    if _idle_timeout(scope) is None or not isinstance(session, dict):
        return
    saved = session.get(_KEY)
    if isinstance(saved, dict) and _is_live(saved, scope):
        # A new value, and not a change in place, so that Starlette sees the
        # change and sends the cookie again.
        session[_KEY] = {**saved, _LAST_SEEN: int(time.time())}


def end_invalid_session(scope: Scope) -> None:
    """Remove the values of a session that has a user who is not signed in now.

    The session middleware calls this for each request, before the route. A
    time limit or a change of the provider ends a session without a request
    of the user. Without this, the values that the application saved for the
    user stay in the cookie, and the next person at the browser can get them.

    The values of a visitor who did not sign in stay. The sign-ins in
    progress also stay, so that a new sign-in can finish.
    """
    session = scope.get("session")
    if not isinstance(session, dict) or _KEY not in session:
        return
    if _valid_user(session[_KEY], scope) is None:
        _remove_values(session)


async def load_user(connection: HTTPConnection) -> User | None:
    """Return the signed-in user, or `None` if there is no valid session.

    A session is valid only for the providers of the application. After a
    change of the provider, a user of the old provider is thus signed out. The
    subject of that user can be the subject of a different person at the new
    provider.

    With an idle timeout, a session is also not valid if the last request of
    the user is older than the idle timeout.

    Args:
        connection: The HTTP request or the WebSocket connection of the user.
    """
    return _valid_user(connection.session.get(_KEY), connection.scope)


def _valid_user(saved: object, scope: Scope) -> User | None:
    """Return the user of a saved session, or `None` if the session is not valid."""
    if not isinstance(saved, dict) or not _is_live(saved, scope):
        return None
    fields = {k: v for k, v in saved.items() if k not in (_EXPIRES_AT, _LAST_SEEN)}
    try:
        user = User.model_validate(fields)
    except ValidationError:
        return None
    issuers = _configured_issuers(scope)
    # An application without the fastgate routes has no provider to compare with.
    if issuers and user.issuer not in issuers:
        return None
    return user


def configured_issuers(connection: HTTPConnection) -> set[str]:
    """Return the issuers of the providers that have routes in the application."""
    return _configured_issuers(connection.scope)


def _configured_issuers(scope: Scope) -> set[str]:
    """Return the issuers of the providers that have routes in the application of the scope."""
    app = scope.get(APP_SCOPE_KEY) or scope.get("app")
    return set(_issuers_of(getattr(app, "routes", ())))


def _issuers_of(routes: Iterable[object]) -> Iterator[str]:
    """Find the issuers of the fastgate routes, also in routers and mounted applications.

    Starlette gives the routes of a mounted application in `routes`. FastAPI
    keeps an included router in `original_router`. That attribute is not a
    public API of FastAPI, so the sign-in route checks that this search still
    finds it. See `fastgate.routes`.
    """
    for route in routes:
        issuer = getattr(getattr(route, "endpoint", None), ISSUER_ATTRIBUTE, None)
        if isinstance(issuer, str):
            yield issuer
        yield from _issuers_of(getattr(route, "routes", None) or ())
        included = getattr(route, "original_router", None)
        yield from _issuers_of(getattr(included, "routes", None) or ())


async def clear_user(request: Request) -> None:
    """Sign the user out. This removes all the session values."""
    request.session.clear()
