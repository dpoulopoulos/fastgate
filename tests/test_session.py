"""Tests for the user model and the private session seam."""

from typing import Any

import pytest
from pydantic import ValidationError

from fastgate import User
from fastgate._session import SESSION_LIFETIME, clear_user, load_user, save_user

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
    """The user has the subject, the email, and the name of the ID token."""
    user = User.from_claims(CLAIMS)
    assert user == User(id="user-1", email="ada@example.com", name="Ada Lovelace")


def test_user_email_and_name_are_optional() -> None:
    """A provider that sends only `sub` still gives a user."""
    assert User.from_claims({"sub": "user-1"}) == User(id="user-1", email=None, name=None)


def test_user_is_immutable() -> None:
    """A route handler cannot change the user by accident."""
    user = User.from_claims(CLAIMS)
    with pytest.raises(ValidationError, match="frozen"):
        user.id = "user-2"  # type: ignore[misc]


async def test_saved_user_can_be_loaded(request_with_session: Any) -> None:
    """The user that the callback saves is the user that a later request loads."""
    user = User.from_claims(CLAIMS)
    await save_user(request_with_session, user)
    assert await load_user(request_with_session) == user


async def test_session_holds_only_a_few_claims_and_no_tokens(request_with_session: Any) -> None:
    """The cookie is readable, so it holds only the ID, the email, the name, and the expiry."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    assert set(request_with_session.session["_fastgate_user"]) == {"id", "email", "name", "exp"}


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


async def test_session_lifetime_is_eight_hours() -> None:
    """The default lifetime is short."""
    assert SESSION_LIFETIME == 8 * 60 * 60


@pytest.mark.parametrize("value", ["text", {"id": "user-1"}, {"exp": 4_000_000_000}, None])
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
    request_with_session.session["user"] = {"id": "user-1", "exp": 4_000_000_000}
    assert await load_user(request_with_session) is None


async def test_cleared_user_cannot_be_loaded(request_with_session: Any) -> None:
    """Sign-out removes the user and all other session values."""
    await save_user(request_with_session, User.from_claims(CLAIMS))
    await clear_user(request_with_session)
    assert await load_user(request_with_session) is None
    assert request_with_session.session == {}
