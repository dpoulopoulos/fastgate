"""Configuration for one OIDC provider."""

from typing import Annotated, Any, Self
from urllib.parse import urlsplit

from pydantic import (
    Field,
    ModelWrapValidatorHandler,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import InitErrorDetails
from pydantic_settings import BaseSettings, SettingsConfigDict

_NonEmptyStr = Annotated[str, Field(min_length=1)]


class ProviderConfig(BaseSettings):
    """The settings that fastgate needs to talk to one OIDC provider.

    Each value comes from an argument, or from an environment variable with
    the `FASTGATE_` prefix (for example `FASTGATE_ISSUER`). An argument wins.

    Attributes:
        issuer: The issuer URL of the provider, exactly as the provider publishes it.
        client_id: The client ID that the provider gave to this application.
        client_secret: The client secret that the provider gave to this application.
        redirect_uri: The URL that the provider sends the user back to after sign-in.
        scopes: The scopes to request. They must include `openid`. In the
            environment, this is a JSON list.
    """

    # pydantic puts the input values in the text of a validation error. At
    # that point the client secret is still plain text, so hide the values.
    model_config = SettingsConfigDict(
        env_prefix="FASTGATE_", frozen=True, hide_input_in_errors=True
    )

    issuer: _NonEmptyStr
    client_id: _NonEmptyStr
    client_secret: Annotated[SecretStr, Field(min_length=1)]
    redirect_uri: _NonEmptyStr
    scopes: tuple[str, ...] = ("openid", "profile", "email")

    @field_validator("issuer", "redirect_uri")
    @classmethod
    def _require_absolute_url(cls, value: str) -> str:
        """Reject a value that is not an absolute HTTP or HTTPS URL.

        The value stays as it is, because the issuer must be equal to the
        `iss` claim.
        """
        parts = urlsplit(value)
        if value != value.strip() or parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(
                "must be an absolute URL that starts with https:// or http://, "
                "with no spaces around it"
            )
        return value

    @field_validator("scopes")
    @classmethod
    def _require_openid(cls, scopes: tuple[str, ...]) -> tuple[str, ...]:
        """Reject scopes without `openid`, because then there is no ID token."""
        if "openid" not in scopes:
            raise ValueError("scopes must include 'openid'")
        return scopes

    @model_validator(mode="wrap")
    @classmethod
    def _hide_input_values(cls, values: Any, handler: ModelWrapValidatorHandler[Self]) -> Self:
        """Keep the input values out of a validation error.

        `hide_input_in_errors` hides the values only in the text of the
        error. This also removes them from `errors()` and `json()`, which a
        log tool can use.

        Raises:
            pydantic.ValidationError: If a setting is missing or not valid.
                The error gives the field and the cause, but no values.
        """
        try:
            return handler(values)
        except ValidationError as error:
            details = [
                InitErrorDetails(
                    type=line["type"], loc=line["loc"], input=None, ctx=line.get("ctx", {})
                )
                for line in error.errors(include_url=False)
            ]
            # `from None`, because the first error holds the values.
            raise ValidationError.from_exception_data(
                error.title, details, hide_input=True
            ) from None

    @property
    def discovery_url(self) -> str:
        """The URL of the provider's discovery document."""
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
