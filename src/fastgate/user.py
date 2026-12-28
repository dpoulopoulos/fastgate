"""The signed-in user."""

from collections.abc import Mapping
from typing import Annotated, Any, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

# The texts that some providers send for `email_verified`, in place of a boolean.
_BOOLEAN_TEXTS = {"true": True, "false": False}


class User(BaseModel):
    """The user that the provider signed in.

    Attributes:
        id: The subject (`sub`) of the ID token. It is unique for one provider
            only. `issuer` and `id` together identify the user.
        issuer: The issuer (`iss`) of the ID token. It is the provider that
            signed the user in.
        email: The email address, if the provider sent it. It is `None` if it
            holds half of a character.
        name: The full name, if the provider sent it. Each half of a character
            in it is the replacement character (U+FFFD).
        email_verified: If the provider verified that the user owns the email
            address. The value `None` means that the provider did not say.
    """

    model_config = ConfigDict(frozen=True)

    id: Annotated[str, Field(min_length=1)]
    issuer: Annotated[str, Field(min_length=1)]
    email: str | None = None
    name: str | None = None
    email_verified: StrictBool | None = None

    # A provider can send half of a UTF-16 surrogate pair, for example half of
    # an emoji. UTF-8 cannot hold it, so no route could return the user. These
    # checks are on the model, so that they also apply to a saved session.

    @field_validator("email")
    @classmethod
    def _drop_broken_email(cls, email: str | None) -> str | None:
        """Return no email for a broken address. A changed address is another address."""
        if email is None or _without_halves(email) == email:
            return email
        return None

    @field_validator("name")
    @classmethod
    def _repair_name(cls, name: str | None) -> str | None:
        """Keep a broken name, because it is only for display."""
        return None if name is None else _without_halves(name)

    @classmethod
    def from_claims(cls, claims: Mapping[str, Any]) -> Self:
        """Return the user for the verified claims of an ID token.

        Raises:
            pydantic.ValidationError: If a claim has the wrong type, or `sub`
                or `iss` is empty.
        """
        return cls(
            id=claims["sub"],
            issuer=claims["iss"],
            email=claims.get("email"),
            name=claims.get("name"),
            email_verified=_as_boolean(claims.get("email_verified")),
        )


def _as_boolean(value: Any) -> Any:
    """Return the boolean for the text `"true"` or `"false"`, and other values as they are.

    OpenID Connect says that `email_verified` is a boolean. Some providers
    send it as text. The model refuses each other value.
    """
    if isinstance(value, str):
        return _BOOLEAN_TEXTS.get(value.lower(), value)
    return value


def _without_halves(text: str) -> str:
    """Return the text with U+FFFD in place of each half of a character."""
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
