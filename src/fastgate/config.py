"""Configuration for one OIDC provider."""

from typing import Annotated

from pydantic import Field, SecretStr, field_validator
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

    model_config = SettingsConfigDict(env_prefix="FASTGATE_", frozen=True)

    issuer: _NonEmptyStr
    client_id: _NonEmptyStr
    client_secret: Annotated[SecretStr, Field(min_length=1)]
    redirect_uri: _NonEmptyStr
    scopes: tuple[str, ...] = ("openid", "profile", "email")

    @field_validator("scopes")
    @classmethod
    def _require_openid(cls, scopes: tuple[str, ...]) -> tuple[str, ...]:
        """Reject scopes without `openid`, because then there is no ID token."""
        if "openid" not in scopes:
            raise ValueError("scopes must include 'openid'")
        return scopes

    @property
    def discovery_url(self) -> str:
        """The URL of the provider's discovery document."""
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
