"""The session cookie of fastgate."""

import logging
import re
import time
from typing import Any

from fastapi import FastAPI
from itsdangerous import BadSignature, SignatureExpired, TimestampSigner, URLSafeSerializer
from starlette.datastructures import MutableHeaders
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import HTTPConnection
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fastgate._session import (
    FACTS_SCOPE_KEY,
    SESSION_LIFETIME,
    SIGN_INS_SCOPE_KEY,
    SessionFacts,
    adds_session,
    end_invalid_session,
    has_sign_ins,
    live_session_id,
    session_id,
    starlette_session,
)
from fastgate.provider import _SIGN_IN_STATE_LIFETIME

_logger = logging.getLogger("fastgate")

# The most bytes that a browser accepts for the name and the value of a cookie.
# It ignores a larger cookie. The `=` between the two does not count.
_MAX_COOKIE_SIZE = 4096
# The characters that the name of a cookie can have: a `token` of RFC 9110.
_COOKIE_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# With the `Secure` flag, the names of the cookies start with this prefix.
# A browser accepts such a name only for a cookie that is `Secure`, has
# `Path=/`, and has no `Domain`. Thus a different subdomain cannot set it. It
# can set a name that only Starlette reads as this one, so fastgate removes
# such a cookie. See `_without_disguised_names`.
_HOST_PREFIX = "__Host-"
# The shortest secret key that fastgate accepts, in characters. A visitor
# gets a signed cookie from the sign-in route, and can test guesses of a
# short key against it offline.
_MIN_SECRET_KEY_LENGTH = 32
# How far the clock of the server that signed a session cookie can be ahead of
# the clock here, in seconds. Authlib permits the same time for an ID token.
_CLOCK_LEEWAY = 120
# The keys of the ASGI scope that hold the session of one application, and the
# facts about it. A mounted application writes its own values to them.
_SCOPE_KEYS = ("session", FACTS_SCOPE_KEY)


class _SessionSigner(TimestampSigner):
    """The signer of the session cookie. It accepts a clock that is a little ahead.

    itsdangerous refuses a signature from the future, also if it is from the next
    second. But the clocks of two servers are never equal. Without this, the user
    can get a 401 directly after the sign-in, from a server that is behind.
    """

    def unsign(
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: bool = False,
    ) -> Any:
        """Return the value of the cookie, if it is not too old and not from the far future."""
        value, signed_at = super().unsign(signed_value, return_timestamp=True)
        if max_age is not None:
            age = self.get_timestamp() - int(signed_at.timestamp())
            if not -_CLOCK_LEEWAY <= age <= max_age:
                raise SignatureExpired(f"Signature age {age} seconds", value, signed_at)
        return (value, signed_at) if return_timestamp else value


class _SignedCookies:
    """The signed cookies of one kind. Each kind has its own names and signature.

    A browser accepts the `__Host-` prefix only with the correct attributes, also
    for the answer that deletes a cookie. Thus they are in one place.
    """

    _KIND: str

    def __init__(
        self, secret_key: str | list[bytes], max_age: int, name_start: str, flags: str
    ) -> None:
        """Make the signer and the attributes of the cookies.

        Args:
            secret_key: The key that signs the cookies, or a list of keys. The last one signs.
            max_age: The lifetime of the cookies, in seconds.
            name_start: The start of the names, before the kind.
            flags: The attributes of the cookies, without the lifetime.
        """
        # The salt makes the signature different from the ones of the other cookies.
        self._serializer = URLSafeSerializer(secret_key, salt=f"fastgate.{self._KIND}")
        self._name_prefix = f"{name_start}_{self._KIND}_"
        self._max_age = max_age
        self._flags = flags

    def _content(self, value: str) -> Any:
        """Return the content of a cookie, or `None` if its signature is wrong."""
        try:
            return self._serializer.loads(value)
        except BadSignature:
            return None

    def _saving_header(self, name: str, content: object) -> str:
        """Return the `Set-Cookie` value that saves the content."""
        value = self._serializer.dumps(content)
        return f"{name}={value}; Max-Age={self._max_age}; {self._flags}"

    def _deletion_header(self, name: str) -> str:
        """Return the `Set-Cookie` value that deletes the cookie."""
        return f"{name}=null; expires=Thu, 01 Jan 1970 00:00:00 GMT; {self._flags}"


class _ActivityCookie(_SignedCookies):
    """The signed cookie with the time of the last request of one session.

    The session cookie holds the user and the values of the application. If
    each answer sent it again, a late answer could put an old session back, for
    example after a sign-out. Thus the time of the last request has a cookie of
    its own. A late answer can then send only a time again.

    Each session has its own cookie name, so a late answer for one session
    does not replace the time of the next one. The value also holds the ID of
    the session, and the signature covers it. Thus the time of one session
    does not count for another one.
    """

    _KIND = "activity"

    def read(self, scope: Scope, session: str) -> int | None:
        """Return the time of the last request of the session, or `None` if no cookie proves it."""
        value = HTTPConnection(scope).cookies.get(self._name_prefix + session)
        if value is None:
            return None
        content = self._content(value)
        if not isinstance(content, dict) or content.get("sid") != session:
            return None
        seen = content.get("seen")
        return seen if isinstance(seen, int) else None

    def headers(self, before: str | None, live: str | None) -> list[str]:
        """Return the `Set-Cookie` values that save this moment and delete an ended session.

        Args:
            before: The ID of the session that the browser sent.
            live: The ID of the session that is live when the answer starts.
        """
        headers = []
        if live is not None:
            content = {"sid": live, "seen": int(time.time())}
            headers.append(self._saving_header(self._name_prefix + live, content))
        if before is not None and before != live:
            headers.append(self._deletion_header(self._name_prefix + before))
        return headers


class _SignInCookies(_SignedCookies):
    """The signed cookies with the values of the sign-ins in progress, one for each sign-in.

    If the values were in the session cookie, the sign-in route would send
    that cookie again. A late answer could then put an old session back, and
    two sign-ins at the same moment would overwrite each other.

    Authlib keeps the values of one sign-in under a key that ends with its
    `state`. The name of the cookie ends with the same `state`. It comes only
    from that key, and never from the URL of the callback. The value holds the
    key too, and the signature covers it.
    """

    _KIND = "sign_in"

    def read(self, scope: Scope) -> tuple[dict[str, Any], bool]:
        """Return the values of the sign-ins that the browser sent, by the key of Authlib.

        Authlib refuses the values that are too old. The second result is `True`
        if a cookie has a wrong signature, so its values are not in the first one.
        """
        sign_ins: dict[str, Any] = {}
        wrong_key = False
        for name, value in HTTPConnection(scope).cookies.items():
            if not name.startswith(self._name_prefix):
                continue
            content = self._content(value)
            if content is None:
                wrong_key = True
                continue
            key, values = content
            if self._name(key) == name:
                sign_ins[key] = values
        return sign_ins, wrong_key

    def headers(self, before: dict[str, Any], after: dict[str, Any]) -> list[str]:
        """Return the `Set-Cookie` values that save the new sign-ins and delete the removed ones."""
        saved = [
            self._saving_header(self._name(key), [key, after[key]])
            for key in after
            if key not in before
        ]
        deleted = [self._deletion_header(self._name(key)) for key in before if key not in after]
        return saved + deleted

    def _name(self, key: str) -> str:
        """Return the name of the cookie for a key of Authlib."""
        return self._name_prefix + key.rpartition("_")[2]


class _SessionKeeper:
    """An ASGI application that puts the session in order, then calls the next one.

    It runs inside the session middleware, after Starlette read the session
    from the cookie, and before the route. It puts the facts about that session
    in the scope, and removes the values of a session that ended. It reads and
    writes the cookies of the sign-ins in progress, and with an idle timeout the
    cookie with the time of the last request. When the answer starts, it puts
    the session of fastgate back in the scope, for Starlette to save.
    """

    def __init__(
        self,
        app: ASGIApp,
        sign_in_cookies: _SignInCookies,
        activity_cookie: _ActivityCookie | None,
        max_age: int,
        idle_timeout: int | None,
    ) -> None:
        """Wrap the next application. Without an idle timeout, there is no activity cookie."""
        self.app = app
        self.max_age = max_age
        self.idle_timeout = idle_timeout
        self.sign_in_cookies = sign_in_cookies
        self.activity_cookie = activity_cookie

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Prove the last activity, end a session that is not valid, then continue.

        The answer to a signed-in user saves the time when the answer starts
        as the last activity. The session itself does not change, so the
        answer does not send the session cookie again.
        """
        cookie = self.activity_cookie
        facts, started_with = self._put_facts(scope)
        end_invalid_session(scope)
        if scope["type"] != "http":
            # A WebSocket connection sends no cookie, so it is not activity.
            await self.app(scope, receive, send)
            return
        session = scope["session"]
        sign_ins_before, facts.wrong_sign_in_key = self.sign_in_cookies.read(scope)
        # The routes of fastgate change this dictionary, also from a copy of the scope.
        sign_ins = dict(sign_ins_before)
        facts.sign_ins = sign_ins

        async def send_with_session(message: Message) -> None:
            if message["type"] != "http.response.start":
                await send(message)
                return
            # A mounted application with its own `SessionMiddleware` puts its
            # session in the same scope. Starlette saves the session that is
            # there now, so put the one of fastgate back.
            current, scope["session"] = scope["session"], session
            cookies = self.sign_in_cookies.headers(sign_ins_before, sign_ins)
            if cookie is not None:
                if started_with in facts.activity:  # Activity until the answer starts, not ends.
                    facts.activity[started_with] = int(time.time())
                cookies += cookie.headers(started_with, live_session_id(scope))
            _add_cookies(message, cookies)
            await send(message)
            # The mounted application can still use its session.
            scope["session"] = current

        await self.app(scope, receive, send_with_session)

    def _put_facts(self, scope: Scope) -> tuple[SessionFacts, str | None]:
        """Put the facts about the session in the scope.

        Returns:
            The facts, and the ID of the session that the browser sent. The ID
            is `None` without a session, and without an idle timeout.
        """
        cookie = self.activity_cookie
        started_with = session_id(scope) if cookie is not None else None
        facts = SessionFacts(
            app=scope.get("app"),
            max_age=self.max_age,
            # Also without an idle timeout, because the outer application can have one.
            idle_timeout=self.idle_timeout,
            session=scope.get("session"),  # A lifespan has none.
        )
        # `end_invalid_session` needs the facts, so they are in the scope before it runs.
        scope[FACTS_SCOPE_KEY] = facts
        if cookie is not None and started_with is not None:
            last_seen = cookie.read(scope, started_with)
            if last_seen is not None:
                facts.activity[started_with] = last_seen
        return facts, started_with


class _SessionMiddleware(SessionMiddleware):
    """Starlette's `SessionMiddleware`, which also tells each request some facts.

    The sign-in needs `max_age` to fix the end of the session. The check of
    the session needs the application, to find its providers, and the idle
    timeout. `_SessionKeeper` puts these `SessionFacts` in the ASGI scope, so a
    mounted sub-application gets them too.
    """

    def __init__(
        self,
        app: ASGIApp,
        secret_key: str,
        cookie_name: str,
        max_age: int,
        https_only: bool,
        idle_timeout: int | None,
    ) -> None:
        """Give the options to Starlette, and the facts to `_SessionKeeper`.

        Each request goes through `_SessionKeeper`.
        """
        name_start = _cookie_name(cookie_name, https_only)
        flags = "path=/; httponly; samesite=lax" + ("; secure" if https_only else "")
        activity_cookie = (
            None
            if idle_timeout is None
            else _ActivityCookie(secret_key, idle_timeout, name_start, flags)
        )
        super().__init__(
            _SessionKeeper(
                app,
                _SignInCookies(secret_key, _SIGN_IN_STATE_LIFETIME, name_start, flags),
                activity_cookie,
                max_age,
                idle_timeout,
            ),
            secret_key=secret_key,
            session_cookie=f"{name_start}_session",
            max_age=max_age,
            same_site="lax",
            https_only=https_only,
        )
        # Starlette signs with `str(secret_key)`, so the old cookies stay valid.
        self.signer = _SessionSigner(str(secret_key))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle the session, and keep the values of an outer application.

        A mounted application gets the scope of the outer one. When its answer
        goes to the outer application, and when it ends, the values of the
        outer one are in the scope again. Thus the middleware of the outer
        application saves its own session.
        """
        if "headers" in scope:
            scope["headers"] = [
                (name, _without_disguised_names(value) if name == b"cookie" else value)
                for name, value in scope["headers"]
            ]
        outer = {key: scope[key] for key in _SCOPE_KEYS if key in scope}

        async def send_to_outer(message: Message) -> None:
            inner = {key: scope[key] for key in outer}
            scope.update(outer)
            if message["type"] == "http.response.start":
                self._warn_about_size(message)
            await send(message)
            # The mounted application can still use its values.
            scope.update(inner)

        try:
            await super().__call__(scope, receive, send_to_outer)
        finally:
            # Also after an error, because the answer with the status 500 then
            # does not go through `send_to_outer`.
            scope.update(outer)

    def _warn_about_size(self, message: Message) -> None:
        """Write a warning if a browser will ignore the session cookie of this answer.

        The other cookies of fastgate are always small.
        """
        start = f"{self.session_cookie}=".encode()
        for name, value in message.get("headers", ()):
            if name.lower() == b"set-cookie" and value.startswith(start):
                size = len(value.partition(b";")[0]) - len(b"=")
                if size > _MAX_COOKIE_SIZE:
                    _logger.warning(
                        "The session cookie has %d bytes in its name and value. A browser "
                        "ignores a cookie with more than %d bytes, so the change to the session "
                        "is lost. The cookie holds the signed-in user and the values in "
                        "request.session.",
                        size,
                        _MAX_COOKIE_SIZE,
                    )


def add_session_middleware(
    app: FastAPI,
    *,
    secret_key: str,
    max_age: int = SESSION_LIFETIME,
    idle_timeout: int | None = None,
    https_only: bool = True,
    cookie_name: str = "fastgate",
) -> None:
    """Add Starlette's `SessionMiddleware` to the application, with safe defaults.

    The cookie is signed, `HttpOnly`, `Secure`, and `SameSite=Lax`. It holds
    the signed-in user. Its name is `__Host-fastgate_session`, so a different
    subdomain cannot set it. The argument `cookie_name` changes the `fastgate`
    part of the name.

    Each sign-in in progress has a cookie of its own for 10 minutes, with the
    same protection. Its name is `__Host-fastgate_sign_in_` and the `state` of
    the sign-in.

    Starlette has only one session for each request. The application shares
    it with fastgate, so it must not add a `SessionMiddleware` of its own.

    Args:
        app: The application.
        secret_key: The key that signs the cookie, a `str` with 32 or more
            characters. Keep it secret. A new key signs out all the users.
        max_age: The lifetime of the session, in whole seconds, from the
            sign-in. No later request makes it longer. The session ends at most
            8 hours after sign-in, also when `max_age` is longer.
        idle_timeout: The longest time between two requests of a signed-in
            user, in whole seconds. After that time with no request, the user is
            signed out. fastgate keeps the time of the last request in a
            second cookie, `__Host-fastgate_activity_` and the ID of the session.
            Each answer to a signed-in user sends that cookie again. The
            default is no idle timeout.
        https_only: Set the `Secure` flag. Turn this off only for local
            development on plain HTTP. Without it, the names of the cookies
            have no `__Host-` prefix.
        cookie_name: The part of the names of the cookies that is specific to
            the application: `__Host-<cookie_name>_session`. A browser does not
            separate the cookies of two ports or two paths, so give each
            application on one host its own name.

    Raises:
        ValueError: If `secret_key` has fewer than 32 characters, `max_age`
            or `idle_timeout` is zero or less, or `cookie_name` has a
            character that the name of a cookie cannot have.
        TypeError: If `secret_key` is not a `str`, or `max_age` or
            `idle_timeout` is not an `int`.
        RuntimeError: If the application already has a `SessionMiddleware`.
    """
    # Starlette signs with `str(secret_key)`. For a pydantic `SecretStr`, that
    # is always `**********`, so anybody could forge a session.
    if not isinstance(secret_key, str):
        raise TypeError(
            f"secret_key must be a str, not {type(secret_key).__name__}. "
            "For a pydantic SecretStr, use secret_key.get_secret_value()."
        )
    if len(secret_key) < _MIN_SECRET_KEY_LENGTH:
        raise ValueError(
            f"secret_key must have {_MIN_SECRET_KEY_LENGTH} or more characters. Make one with: "
            'python -c "import secrets; print(secrets.token_urlsafe(32))"'
        )
    _check_seconds("max_age", max_age)
    if idle_timeout is not None:
        _check_seconds("idle_timeout", idle_timeout)
    if not _COOKIE_NAME.fullmatch(cookie_name):
        raise ValueError(
            f"cookie_name must be one or more letters, digits, or !#$%&'*+-.^_`|~, "
            f"not {cookie_name!r}."
        )
    if adds_session(app):
        raise RuntimeError(
            "The application already has a SessionMiddleware. Starlette has only one session "
            "for each request, so use only add_session_middleware and keep your own values in "
            "request.session."
        )
    app.add_middleware(
        _SessionMiddleware,
        secret_key=secret_key,
        cookie_name=cookie_name,
        max_age=max_age,
        idle_timeout=idle_timeout,
        https_only=https_only,
    )


async def call_with_sign_ins(app: ASGIApp, scope: Scope, receive: Receive, send: Send) -> None:
    """Call a fastgate route, and keep the sign-ins in progress out of the session.

    `_SessionKeeper` does this for an application with `add_session_middleware`.
    This does it for one with the `SessionMiddleware` of Starlette. The cookies
    of the sign-ins have the secret key and the attributes of its session
    cookie, so the values have the same protection as in the session.

    If fastgate cannot find the middleware, it has no key for the cookies. Then
    the values stay in the session.
    """
    session = None if has_sign_ins(scope) else starlette_session(scope)
    # If this finds the middleware of fastgate, a mount in the application has a
    # session of its own, and fastgate cannot find the middleware of that one.
    if session is None or isinstance(session, _SessionMiddleware):
        await app(scope, receive, send)
        return
    cookies = _SignInCookies(
        session.signer.secret_keys,
        _SIGN_IN_STATE_LIFETIME,
        session.session_cookie,
        f"path={session.path}; {session.security_flags}",
    )
    before, _ = cookies.read(scope)
    sign_ins = dict(before)
    scope[SIGN_INS_SCOPE_KEY] = sign_ins

    async def send_with_cookies(message: Message) -> None:
        if message["type"] == "http.response.start":
            _add_cookies(message, cookies.headers(before, sign_ins))
        await send(message)

    await app(scope, receive, send_with_cookies)


def _add_cookies(message: Message, cookies: list[str]) -> None:
    """Add the `Set-Cookie` values to the start of an answer.

    The cookies are for one user, so a shared cache must not reuse them.
    """
    message.setdefault("headers", [])  # ASGI does not require the key.
    headers = MutableHeaders(scope=message)
    if cookies:
        headers.add_vary_header("Cookie")
    for value in cookies:
        headers.append("Set-Cookie", value)


def _without_disguised_names(cookies: bytes) -> bytes:
    """Remove each cookie with a name that Starlette reads as a different name.

    Starlette removes all that is white space for Python from the ends of a
    name, for example the byte 0xA0. For a browser, only the space and the tab
    are white space. Thus a different subdomain can set the name of the session
    cookie with that byte before it, and Starlette reads the session cookie. An
    error would let that subdomain lock the user out, so the cookie is ignored.
    """

    def is_honest(cookie: bytes) -> bool:
        name = cookie.partition(b"=")[0].strip(b" \t").decode("latin-1")
        return name == name.strip()

    return b";".join(cookie for cookie in cookies.split(b";") if is_honest(cookie))


def _cookie_name(name: str, https_only: bool) -> str:
    """Return the name of a cookie, with the `__Host-` prefix if the cookie is `Secure`."""
    return _HOST_PREFIX + name if https_only else name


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
