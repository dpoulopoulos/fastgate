"""The signed-in user."""

from collections.abc import Mapping
from typing import Annotated, Any, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool

# The texts that some providers send for `email_verified`, in place of a boolean.
_BOOLEAN_TEXTS = {"true": True, "false": False}


class User(BaseModel):
    """The user that the provider signed in.

    Attributes:
        id: The subject (`sub`) of the ID token. It is unique for one provider
            only. `issuer` and `id` together identify the user.
        issuer: The issuer (`iss`) of the ID token. It is the provider that
            signed the user in.
        email: The email address, if the provider sent it.
        name: The full name, if the provider sent it.
        email_verified: If the provider verified that the user owns the email
            address. The value `None` means that the provider did not say.
    """

    model_config = ConfigDict(frozen=True)

    id: Annotated[str, Field(min_length=1)]
    issuer: Annotated[str, Field(min_length=1)]
    email: str | None = None
    name: str | None = None
    email_verified: StrictBool | None = None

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
