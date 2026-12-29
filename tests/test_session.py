"""Tests for the user model and the private session seam."""

import time
from typing import Any

import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp

from fastgate import User
from fastgate._session import (
    FACTS_SCOPE_KEY,
    SESSION_LIFETIME,
    SessionFacts,
    adds_session,
    clear_user,
    load_user,
    save_user,
)

pytestmark = pytest.mark.anyio

CLAIMS = {
    "iss": "https://idp.example.com",
    "sub": "user-1",
    "aud": "my-client",
    "email": "ada@example.com",
    "name": "Ada Lovelace",
    "nonce": "n-1",
}


def test_user_comes_from_the_id_token_claims() -> None:
    """The user has the subject, the issuer, the email, and the name of the ID token."""
    user = User.from_claims(CLAIMS)
    assert user == User(
        id="user-1", issuer="https://idp.example.com", email="ada@example.com", name="Ada Lovelace"
    )


def test_user_email_and_name_are_optional() -> None:
    """An ID token with only the required claims still gives a user."""
    user = User.from_claims({"iss": "https://idp.example.com", "sub": "user-1"})
    assert user == User(id="user-1", issuer="https://idp.example.com", email=None, name=None)


@pytest.mark.parametrize("issuer", ["", 12345, None])
def test_user_needs_an_issuer(issuer: object) -> None:
    """The subject is unique for one provider only, so a user without an issuer is not known."""
    with pytest.raises(ValidationError):
        User.from_claims({**CLAIMS, "iss": issuer})


@pytest.mark.parametrize(
    ("claim", "expected"),
    [(True, True), (False, False), ("true", True), ("false", False), ("TRUE", True)],
)
def test_user_tells_if_the_email_is_verified(claim: object, expected: bool) -> None:
    """Some providers send the text `"true"` and not a boolean. Both are read."""
    user = User.from_claims({**CLAIMS, "email_verified": claim})
    assert user.email_verified is expected


def test_user_without_the_email_verified_claim_does_not_say() -> None:
    """The value `None` means that the provider did not say. It does not mean verified."""
    assert User.from_claims(CLAIMS).email_verified is None


@pytest.mark.parametrize("claim", ["yes", "1", "", 1, 0, ["true"]])
def test_user_with_an_unclear_email_verified_claim_is_rejected(claim: object) -> None:
    """A value that is not clearly true or false is not a guess that fastgate makes."""
    with pytest.raises(ValidationError):
        User.from_claims({**CLAIMS, "email_verified": claim})


def test_user_is_immutable() -> None:
    """A route handler cannot change the user by accident."""
    user = User.from_claims(CLAIMS)
    with pytest.raises(ValidationError, match="frozen"):
        user.id = "user-2"  # type: ignore[misc]


def _add_facts(
    request: Any, *, max_age: int = SESSION_LIFETIME, idle_timeout: int | None = None
) -> SessionFacts:
    """Give the request the facts that the session middleware of fastgate puts in its scope."""
    facts = SessionFacts(app=None, max_age=max_age, idle_timeout=idle_timeout)
    request.scope[FACTS_SCOPE_KEY] = facts
    return facts


async def test_saved_user_can_be_loaded(request_with_session: Any) -> None:
    """The user that the callback saves is the user that a later request loads."""
    user = User.from_claims(CLAIMS)
    await save_user(request_with_session, user)
    assert await load_user(request_with_session) == user


async def test_session_holds_only_a_few_claims_and_no_tokens(request_with_session: Any) -> None:
    """The cookie is readable, so it holds only a few claims of the user, and the expiry."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert set(request_with_session.session["_fastgate_user"]) == {
        "id",
        "issuer",
        "email",
        "name",
        "email_verified",
        "exp",
    }


async def test_save_user_removes_the_old_session_values(request_with_session: Any) -> None:
    """A new sign-in starts with a clean session."""
    request_with_session.session["leftover"] = "value"
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert list(request_with_session.session) == ["_fastgate_user"]


async def test_save_user_keeps_the_other_sign_ins_in_progress(request_with_session: Any) -> None:
    """A sign-in in another tab can still finish. Authlib checks its values and their age."""
    request_with_session.session["_state_oidc_abc"] = {"data": {"nonce": "n-2"}, "exp": 1}
    request_with_session.session["_state_other_abc"] = "value"
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert set(request_with_session.session) == {"_state_oidc_abc", "_fastgate_user"}


async def test_no_user_without_a_sign_in(request_with_session: Any) -> None:
    """An empty session has no user."""
    assert await load_user(request_with_session) is None


async def test_user_expires_after_the_session_lifetime(
    request_with_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The session ends after a fixed time, also when the user stays active."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    saved_at = request_with_session.session["_fastgate_user"]["exp"] - SESSION_LIFETIME
    monkeypatch.setattr("time.time", lambda: saved_at + SESSION_LIFETIME + 1)
    assert await load_user(request_with_session) is None


async def test_session_has_no_time_of_the_last_request_without_an_idle_timeout(
    request_with_session: Any,
) -> None:
    """Without an idle timeout, the cookie holds only the user and the end of the session."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    saved = request_with_session.session["_fastgate_user"]
    assert set(saved) == {*User.model_fields, "exp"}
    assert request_with_session.scope == {}


async def test_session_has_an_id_and_no_time_with_an_idle_timeout(
    request_with_session: Any,
) -> None:
    """The time of the last request is not in the session, so no answer must send it again."""
    facts = _add_facts(request_with_session, idle_timeout=900)
    await save_user(request_with_session, User.from_claims(CLAIMS))
    saved = request_with_session.session["_fastgate_user"]
    assert set(saved) == {*User.model_fields, "exp", "sid"}
    assert list(facts.activity) == [saved["sid"]]


async def test_each_sign_in_gets_a_new_session_id(request_with_session: Any) -> None:
    """The time of an old session does not count for a new one."""
    _add_facts(request_with_session, idle_timeout=900)
    await save_user(request_with_session, User.from_claims(CLAIMS))
    first = request_with_session.session["_fastgate_user"]["sid"]
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert request_with_session.session["_fastgate_user"]["sid"] != first


async def test_user_is_loaded_before_the_idle_timeout(request_with_session: Any) -> None:
    """With an idle timeout, the sign-in is the first activity."""
    _add_facts(request_with_session, idle_timeout=900)
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert await load_user(request_with_session) == User.from_claims(CLAIMS)


async def test_user_expires_after_the_idle_timeout(
    request_with_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The session ends when the last request is older than the idle timeout."""
    facts = _add_facts(request_with_session, idle_timeout=900)
    await save_user(request_with_session, User.from_claims(CLAIMS))
    (seen,) = facts.activity.values()
    monkeypatch.setattr("time.time", lambda: seen + 901)
    assert await load_user(request_with_session) is None


async def test_user_is_not_loaded_without_a_proof_of_the_last_request(
    request_with_session: Any,
) -> None:
    """With an idle timeout, the session alone does not sign the user in."""
    facts = _add_facts(request_with_session, idle_timeout=900)
    await save_user(request_with_session, User.from_claims(CLAIMS))
    facts.activity = {"another-session": int(time.time())}
    assert await load_user(request_with_session) is None


async def test_session_from_before_the_idle_timeout_was_set_is_rejected(
    request_with_session: Any,
) -> None:
    """A session without an ID cannot prove that the user is active."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    _add_facts(request_with_session, idle_timeout=900)
    assert await load_user(request_with_session) is None


async def test_user_expires_after_a_shorter_max_age(request_with_session: Any) -> None:
    """The session ends at the `max_age` of the cookie, if that comes first."""
    _add_facts(request_with_session, max_age=900)
    before = int(time.time())
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert before + 900 <= request_with_session.session["_fastgate_user"]["exp"] <= before + 901


async def test_user_expires_after_the_session_lifetime_with_a_longer_max_age(
    request_with_session: Any,
) -> None:
    """A longer `max_age` does not move the fixed limit."""
    _add_facts(request_with_session, max_age=SESSION_LIFETIME * 2)
    before = int(time.time())
    await save_user(request_with_session, User.from_claims(CLAIMS))
    expires_at = request_with_session.session["_fastgate_user"]["exp"]
    assert before + SESSION_LIFETIME <= expires_at <= before + SESSION_LIFETIME + 1


async def test_session_lifetime_is_eight_hours() -> None:
    """The default lifetime is short."""
    assert SESSION_LIFETIME == 8 * 60 * 60


@pytest.mark.parametrize(
    "value",
    [
        "text",
        {"id": "user-1", "issuer": "https://idp.example.com"},
        {"exp": 4_000_000_000},
        {"id": "user-1", "exp": 4_000_000_000},
        None,
    ],
)
async def test_damaged_session_value_gives_no_user(
    request_with_session: Any, value: object
) -> None:
    """A session value with the wrong shape does not sign anybody in."""
    request_with_session.session["_fastgate_user"] = value
    assert await load_user(request_with_session) is None


async def test_user_value_of_the_application_does_not_sign_anybody_in(
    request_with_session: Any,
) -> None:
    """The application can use the key `user` for its own data. fastgate does not read it."""
    request_with_session.session["user"] = {
        "id": "user-1",
        "issuer": "https://idp.example.com",
        "exp": 4_000_000_000,
    }
    assert await load_user(request_with_session) is None


async def test_session_from_before_email_verified_can_be_loaded(
    request_with_session: Any,
) -> None:
    """A session that an older fastgate saved has no `email_verified`, and it is still valid."""
    request_with_session.session["_fastgate_user"] = {
        "id": "user-1",
        "issuer": "https://idp.example.com",
        "email": "ada@example.com",
        "name": "Ada Lovelace",
        "exp": 4_000_000_000,
    }
    user = await load_user(request_with_session)
    assert user is not None
    assert user.email_verified is None


async def test_saved_user_keeps_email_verified(request_with_session: Any) -> None:
    """The value goes into the session with the other fields."""
    user = User.from_claims({**CLAIMS, "email_verified": False})
    await save_user(request_with_session, user)
    loaded = await load_user(request_with_session)
    assert loaded is not None
    assert loaded.email_verified is False


async def test_saved_user_with_half_of_an_emoji_can_be_returned(request_with_session: Any) -> None:
    """A session from before the update can hold a text that UTF-8 cannot."""
    request_with_session.session["_fastgate_user"] = {
        "id": "user-1",
        "issuer": "https://idp.example.com",
        "email": "ada\ud83d@example.com",
        "name": "Ada \ud83d",
        "exp": 4_000_000_000,
    }
    user = await load_user(request_with_session)
    assert user is not None
    assert user.email is None
    assert user.name == "Ada \ufffd"


async def test_session_without_an_issuer_gives_no_user(request_with_session: Any) -> None:
    """A session from before the issuer was saved cannot say which provider signed the user in."""
    request_with_session.session["_fastgate_user"] = {
        "id": "user-1",
        "email": "ada@example.com",
        "name": "Ada Lovelace",
        "exp": 4_000_000_000,
    }
    assert await load_user(request_with_session) is None


async def test_sign_out_removes_the_values_of_the_application(request_with_session: Any) -> None:
    """A value that the application saved after sign-in does not stay after sign-out."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    request_with_session.session["cart"] = ["book"]
    await clear_user(request_with_session)
    assert request_with_session.session == {}


async def test_cleared_user_cannot_be_loaded(request_with_session: Any) -> None:
    """Sign-out removes the user and all other session values."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    await clear_user(request_with_session)
    assert await load_user(request_with_session) is None
    assert request_with_session.session == {}


class OwnSessionMiddleware(SessionMiddleware):
    """A subclass, as an application can have one."""


def wrap_in_gzip(app: ASGIApp) -> ASGIApp:
    """Return a middleware from a function, which `add_middleware` also accepts."""
    return GZipMiddleware(app)


@pytest.mark.parametrize(
    ("middleware", "options", "expected"),
    [
        (SessionMiddleware, {"secret_key": "key"}, True),
        (OwnSessionMiddleware, {"secret_key": "key"}, True),
        (GZipMiddleware, {}, False),
        (wrap_in_gzip, {}, False),
    ],
    ids=["session", "subclass", "other class", "function"],
)
def test_only_a_session_middleware_adds_a_session(
    middleware: Any, options: dict[str, str], expected: bool
) -> None:
    """A middleware can be a class or a function, and only a session class counts."""
    app = FastAPI()
    app.add_middleware(middleware, **options)
    assert adds_session(app) is expected


def test_an_object_without_middleware_adds_no_session() -> None:
    """A mounted application can be any ASGI application."""
    assert adds_session(object()) is False
