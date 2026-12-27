"""The signed-in user."""

from collections.abc import Mapping
from typing import Annotated, Any, Self

from pydantic import BaseModel, ConfigDict, Field


class User(BaseModel):
    """The user that the provider signed in.

    Attributes:
        id: The subject (`sub`) of the ID token. It is unique for one provider.
        email: The email address, if the provider sent it.
        name: The full name, if the provider sent it.
    """

    model_config = ConfigDict(frozen=True)

    id: Annotated[str, Field(min_length=1)]
    email: str | None = None
    name: str | None = None

    @classmethod
    def from_claims(cls, claims: Mapping[str, Any]) -> Self:
        """Return the user for the verified claims of an ID token.

        Raises:
            pydantic.ValidationError: If a claim is not text, or `sub` is empty.
        """
        return cls(id=claims["sub"], email=claims.get("email"), name=claims.get("name"))
