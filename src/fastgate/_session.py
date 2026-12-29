"""The private seam between fastgate and the place where the signed-in user lives.

Today the user lives in the Starlette cookie session. Only the functions in
this module read or write the user there. A database store can replace the
cookie later without a change to the public API. The functions are `async`
for that reason: a database lookup must wait, and a cookie read does not.
"""

import secrets
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError
from starlette.middleware.sessions import Session, SessionMiddleware
from starlette.requests import HTTPConnection, Request
from starlette.types import Scope

from fastgate.user import User

# The longest time that a user stays signed in, in seconds. The time starts at
# sign-in and does not grow when the user is active.
SESSION_LIFETIME = 8 * 60 * 60
# Where the session middleware of fastgate puts its `SessionFacts`, in the ASGI
# scope of each request. Read them with `_facts`.
FACTS_SCOPE_KEY = "fastgate.facts"
# Where the fastgate routes put the sign-ins in progress, in the ASGI scope, if
# the session middleware is the one of Starlette. Read them with `_sign_ins`.
SIGN_INS_SCOPE_KEY = "fastgate.sign_ins"
# Where `_configured_clients` keeps its result for one request, in the ASGI
# scope: the application that it searched, and the clients that it found.
_CLIENTS_SCOPE_KEY = "fastgate.clients"
# The attribute of each fastgate route handler that holds the issuer and the
# client ID of its provider. `load_user` finds the configured clients through it.
CLIENT_ATTRIBUTE = "_fastgate_client"

# The application shares the session with fastgate. The key has a prefix, so
# that a value of the application, for example `user`, does not collide.
_KEY = "_fastgate_user"
# The values that fastgate saves with the user: the end of the session, the
# client ID of the provider, and with an idle timeout the ID of the session.
# They are not fields of `User`.
_EXPIRES_AT = "exp"
_CLIENT_ID = "aud"
_SESSION_ID = "sid"
# The start of the keys where Authlib keeps the values of a sign-in in
# progress, for a client with a name that starts with `oidc_`. See
# `fastgate.provider`.
_SIGN_IN_PREFIX = "_state_oidc_"


@dataclass(eq=False)
class SessionFacts:
    """What the session middleware of fastgate knows about one session, for one request.

    A mounted application gets the same scope, but it can have a different
    session. Thus the facts hold their session, and `_facts` gives them only
    for that one. A copy of the scope has the same object, so a change there is
    seen everywhere.

    Args:
        app: The application that the session middleware belongs to. A mounted
            sub-application has a different `scope["app"]`.
        max_age: The `max_age` of the session cookie, in seconds.
        idle_timeout: The idle timeout in seconds, or `None` if there is none.
        session: The session of the middleware. A lifespan has none.
        activity: The time of the last request of each session that the
            request could prove, by the session ID. See `save_user`.
        sign_ins: The values of the sign-ins in progress. The middleware saves
            each of them in a cookie of its own. Only an HTTP request has them.
        wrong_sign_in_key: `True` if the browser sent a sign-in cookie with a
            wrong signature.
        ended: `True` if `end_invalid_session` removed values from the session.
            See `delete_ended_session`.
    """

    app: object
    max_age: int
    idle_timeout: int | None
    session: object = None
    activity: dict[str, int] = field(default_factory=dict)
    sign_ins: dict[str, Any] | None = None
    wrong_sign_in_key: bool = False
    ended: bool = False


def _facts(scope: Scope) -> SessionFacts | None:
    """Return the facts about the session of the request, or `None` if there are none.

    A mounted application with a different session middleware also gets the
    scope of the outer application. The facts there are about the outer
    session, so they do not count for its own one.
    """
    facts = scope.get(FACTS_SCOPE_KEY)
    if isinstance(facts, SessionFacts) and facts.session is scope.get("session"):
        return facts
    return None


async def save_user(request: Request, user: User, *, client_id: str | None = None) -> None:
    """Sign the user in. This removes the old session values first.

    The values of the other sign-ins in progress stay, so that a sign-in in
    another tab can still finish. This is also true when they are in the
    session. Authlib checks each of them, and refuses one that is too old.

    The cookie is signed but not encrypted. Thus it holds only the fields of
    `User`, the expiry time, the client ID, and the ID of the session, and no
    tokens.

    `client_id` is the client that the provider signed the user in to. An
    application with fastgate routes refuses a session without it.

    The expiry time is fixed here, at sign-in. Starlette counts the `max_age`
    of the cookie from the last time that it sent the cookie, and it sends
    the cookie again after each change to the session. Thus `max_age` alone
    does not end the session on time.

    With an idle timeout, the sign-in is the first activity of the user. The
    time of the last request is not in the session. The session middleware
    keeps it in a second cookie, with the ID of the session. Thus an answer to
    a signed-in user does not send the session again, and a late answer
    cannot put an old session back. The ID is new at each sign-in, so the
    time of one session does not count for another one.
    """
    if _sign_ins(request.scope) is None:
        _remove_values(request.session)
    else:
        # The sign-ins are not in the session. An earlier version of fastgate
        # can have left some there, and nothing else removes them.
        request.session.clear()
    now = int(time.time())
    saved = {**user.model_dump(), _EXPIRES_AT: now + _lifetime(request)}
    if client_id is not None:
        saved[_CLIENT_ID] = client_id
    facts = _facts(request.scope)
    if facts is not None and facts.idle_timeout is not None:
        session_id = secrets.token_hex(16)
        saved[_SESSION_ID] = session_id
        facts.activity[session_id] = now
    request.session[_KEY] = saved


def sign_in_request(request: Request) -> Request:
    """Return the request to give to Authlib, which keeps the sign-in values in its session.

    If the sign-ins have cookies of their own, the session of the returned
    request is the dictionary of the sign-ins in progress. Authlib then does
    not change the session of the user. Thus the answer of the sign-in route
    does not send the session cookie, and cannot put an old session back.

    With a session middleware that fastgate cannot find, there are no cookies
    for the sign-ins. There Authlib keeps the values in the session.
    """
    sign_ins = _sign_ins(request.scope)
    if sign_ins is None:
        return request
    return Request({**request.scope, "session": sign_ins}, request.receive)


def has_sign_in_values(request: Request) -> bool:
    """Tell if the browser sent the values of a sign-in in progress, of any `state`."""
    sign_ins = _sign_ins(request.scope)
    values = request.session if sign_ins is None else sign_ins
    return any(key.startswith(_SIGN_IN_PREFIX) for key in values)


def has_wrong_sign_in_key(request: Request) -> bool:
    """Tell if the browser sent sign-in values that a different secret key signed."""
    facts = _facts(request.scope)
    return facts is not None and facts.wrong_sign_in_key


def _sign_ins(scope: Scope) -> dict[str, Any] | None:
    """Return the sign-ins in progress, or `None` if they are in the session."""
    facts = _facts(scope)
    sign_ins = scope.get(SIGN_INS_SCOPE_KEY) if facts is None else facts.sign_ins
    return sign_ins if isinstance(sign_ins, dict) else None


def has_sign_ins(scope: Scope) -> bool:
    """Tell if the sign-ins in progress have cookies of their own for this request."""
    return _sign_ins(scope) is not None


def starlette_session(scope: Scope) -> SessionMiddleware | None:
    """Return the `SessionMiddleware` of the application, or `None` if fastgate cannot find it.

    The search finds one that the application added with `add_middleware`, if
    each middleware around it keeps the application that it wraps in `app`. It
    does not find one around the application, or a subclass with no signer. The
    innermost one counts, because its session is the one that the route gets.
    """
    layers = _layers(getattr(scope.get("app"), "middleware_stack", None))
    found = [layer for layer in layers if isinstance(layer, SessionMiddleware)]
    return found[-1] if found and hasattr(found[-1], "signer") else None


def _remove_values(session: dict[str, object]) -> None:
    """Remove the user and the values of the application.

    Keep the sign-ins in progress. They are in the session only with a session
    middleware that fastgate cannot find.
    """
    for key in list(session):
        if not key.startswith(_SIGN_IN_PREFIX):
            del session[key]


def _lifetime(request: Request) -> int:
    """Return how long a new session lives: the smaller of `max_age` and the fixed limit."""
    facts = _facts(request.scope)
    return SESSION_LIFETIME if facts is None else min(facts.max_age, SESSION_LIFETIME)


def _is_live(saved: dict[str, object], scope: Scope) -> bool:
    """Tell if a saved session is before its fixed end, and inside the idle timeout.

    With an idle timeout, a session is live only if the request proved the
    time of its last request. A session from before the idle timeout was set
    has no ID, so it cannot prove that the user is active.
    """
    now = time.time()
    expires_at = saved.get(_EXPIRES_AT)
    if not isinstance(expires_at, int) or expires_at < now:
        return False
    facts = _facts(scope)
    if facts is None or facts.idle_timeout is None:
        return True
    session_id = saved.get(_SESSION_ID)
    last_seen = facts.activity.get(session_id) if isinstance(session_id, str) else None
    return isinstance(last_seen, int) and last_seen + facts.idle_timeout >= now


def session_id(scope: Scope) -> str | None:
    """Return the ID of the session of the user, also if the session ended.

    Only a session from a sign-in with an idle timeout has an ID.
    """
    session = scope.get("session")
    saved = session.get(_KEY) if isinstance(session, dict) else None
    value = saved.get(_SESSION_ID) if isinstance(saved, dict) else None
    # The ID is a part of a cookie name, so it must have only letters and digits.
    return value if isinstance(value, str) and value.isalnum() else None


def live_session_id(scope: Scope) -> str | None:
    """Return the ID of the session of the user, or `None` if nobody is signed in now."""
    session = scope.get("session")
    if not isinstance(session, dict) or _valid_user(session.get(_KEY), scope) is None:
        return None
    return session_id(scope)


def end_invalid_session(scope: Scope) -> None:
    """Remove the values of a session that has a user who is not signed in now.

    The session middleware calls this for each request, before the route. A
    time limit or a change of the provider ends a session without a request
    of the user. Without this, the values that the application saved for the
    user are there for the route, and the next person at the browser can get
    them.

    The removal does not change the cookie. The answer of this request can be
    late, after the user signed in again, and it would delete the new session.
    See `delete_ended_session`.

    The values of a visitor who did not sign in stay. The sign-ins in
    progress also stay, so that a new sign-in can finish.
    """
    session = scope.get("session")
    if not isinstance(session, dict) or _KEY not in session:
        return
    if _valid_user(session[_KEY], scope) is None:
        for key in list(session):
            if not key.startswith(_SIGN_IN_PREFIX):
                # `del` tells Starlette to send the cookie. This does not.
                dict.__delitem__(session, key)
        facts = _facts(scope)
        if facts is not None:
            facts.ended = True


def delete_ended_session(connection: HTTPConnection) -> None:
    """Let this answer save the session, if `end_invalid_session` removed values from it.

    Call this only for an answer that goes out before the route runs, so that
    it is seldom late. A session with no values deletes the cookie.
    """
    session = connection.scope.get("session")
    facts = _facts(connection.scope)
    if facts is not None and facts.ended and isinstance(session, Session):
        session.modified = True


async def load_user(connection: HTTPConnection) -> User | None:
    """Return the signed-in user, or `None` if there is no valid session.

    A session is valid only for the providers of the application, with their
    issuer and client ID. After a change of the provider, a user of the old
    provider is thus signed out. The subject of that user can be the subject of
    a different person at the new provider. A session of a different client of
    the same provider is also not valid, because the provider can let a person
    use one client and not the other one.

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
    own_keys = (_EXPIRES_AT, _CLIENT_ID, _SESSION_ID)
    fields = {k: v for k, v in saved.items() if k not in own_keys}
    try:
        user = User.model_validate(fields)
    except ValidationError:
        return None
    clients = _configured_clients(scope)
    # An application without the fastgate routes has no provider to compare with.
    if clients and (user.issuer, saved.get(_CLIENT_ID)) not in clients:
        return None
    return user


def is_configured_client(connection: HTTPConnection, issuer: str, client_id: str) -> bool:
    """Tell if the search of the application finds the routes of this client."""
    return (issuer, client_id) in _configured_clients(connection.scope)


def _configured_clients(scope: Scope) -> frozenset[tuple[str, str]]:
    """Return the clients of the providers that have routes in the application of the scope.

    A client is the issuer of a provider and the client ID of the application
    there.

    A search reads all the routes, so one request does it only one time for
    each application. The next request searches again, because an application
    can add routes at any time. Without the session middleware of fastgate,
    the application is `scope["app"]`, which changes in a mounted application.

    A mounted application can have the `SessionMiddleware` of Starlette and
    fastgate routes. The session is then its own, so the search is in
    `scope["app"]`. If there are no clients there, the clients of the outer
    application count, so that not all clients are accepted.
    """
    facts = scope.get(FACTS_SCOPE_KEY)
    # The outer application counts also for a different session, so do not use `_facts` here.
    app = (facts.app if isinstance(facts, SessionFacts) else None) or scope.get("app")
    if isinstance(facts, SessionFacts) and _facts(scope) is None:
        inner = scope.get("app")
        if next(_clients_of(getattr(inner, "routes", ())), None) is not None:
            app = inner
    found = scope.get(_CLIENTS_SCOPE_KEY)
    if found is None or found[0] is not app:
        found = (app, frozenset(_clients_of(getattr(app, "routes", ()))))
        scope[_CLIENTS_SCOPE_KEY] = found
    clients: frozenset[tuple[str, str]] = found[1]
    return clients


def _clients_of(
    routes: Iterable[object], seen: dict[int, object] | None = None
) -> Iterator[tuple[str, str]]:
    """Find the clients of the fastgate routes, also in routers and mounted applications.

    The search does not go into a mounted application that has its own
    session. A sign-in there does not sign the user in to the outer
    application.

    Starlette gives the routes of a mounted application in `routes`, but not
    of one inside a middleware. See `_routes_behind`. FastAPI keeps an included
    router in `original_router`. That attribute is not a public API of FastAPI,
    so the sign-in route checks that this search still finds it. See
    `fastgate.routes`.

    The search reads each route only one time, so it also ends for a circle. An
    application can mount itself, and a route of Bottle keeps its application in
    `app`. `seen` keeps each route, because Python can give the `id` of an object
    that is gone to a new one.
    """
    seen = {} if seen is None else seen
    for route in routes:
        if id(route) in seen:
            continue
        seen[id(route)] = route
        client = getattr(getattr(route, "endpoint", None), CLIENT_ATTRIBUTE, None)
        if isinstance(client, tuple):
            yield client
        if _has_own_session(getattr(route, "app", None)):
            continue
        yield from _clients_of(getattr(route, "routes", None) or _routes_behind(route), seen)
        included = getattr(route, "original_router", None)
        yield from _clients_of(getattr(included, "routes", None) or (), seen)


def _has_own_session(app: object) -> bool:
    """Tell if a mounted application has a `SessionMiddleware` of its own.

    The middleware can be around the application, or one that the application
    added with `add_middleware`.
    """
    layers = _layers(app)
    return any(isinstance(layer, SessionMiddleware) or adds_session(layer) for layer in layers)


def adds_session(app: object) -> bool:
    """Tell if an application added a `SessionMiddleware` with `add_middleware`.

    A middleware can also be a function, so look first if it is a class.
    """
    added = (middleware.cls for middleware in getattr(app, "user_middleware", ()))
    return any(isinstance(cls, type) and issubclass(cls, SessionMiddleware) for cls in added)


def _routes_behind(route: object) -> Iterable[object]:
    """Return the routes of an application that is mounted inside a middleware."""
    for layer in _layers(getattr(route, "app", None)):
        if hasattr(layer, "routes"):
            return getattr(layer, "routes", None) or ()
    return ()


def _layers(app: object) -> Iterator[object]:
    """Return an application, then each application that it wraps.

    By convention, a middleware keeps the application that it wraps in `app`.
    Each one comes only one time, so the walk also ends for a circle.
    """
    seen: set[int] = set()
    while app is not None and id(app) not in seen:
        seen.add(id(app))
        yield app
        app = getattr(app, "app", None)


async def clear_user(request: Request) -> None:
    """Sign the user out. This removes all the session values and the sign-ins in progress."""
    sign_ins = _sign_ins(request.scope)
    if sign_ins is not None:
        sign_ins.clear()
    request.session.clear()
