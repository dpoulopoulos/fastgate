"""Configuration for one OIDC provider."""

import re
from typing import Annotated, Any, Self
from urllib.parse import urlsplit

import httpx2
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
# A host name, or an IP address. `\w` includes the letters of an international name,
# and an IPv6 address can end with a zone such as `%25eth0`. A variable that nothing
# replaced, such as `${HOST}` or `%HOST%`, does not match.
_HOST = re.compile(r"[\w.-]+|[0-9a-f:.]+(%[\w.-]+)?")
# White space, the start of a fragment, the braces of a variable that nothing replaced,
# and the `<` and `>` of a placeholder.
_NOT_IN_A_URL = re.compile(r"[\s#{}<>]")
# The control characters, for example the line break at the end of a secret from a file.
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")


def is_usable_url(value: object) -> bool:
    """Tell if the value is an absolute HTTP or HTTPS URL that a request can use.

    The settings and the endpoints in the discovery document use this rule.
    """
    if not isinstance(value, str) or _NOT_IN_A_URL.search(value):
        return False
    try:
        parts = urlsplit(value)
        # `port` raises a `ValueError` if it is not a number from 0 to 65535.
        port = parts.port
        # The HTTP client also refuses, for example, a control character or a
        # wrong IPv4 address.
        httpx2.URL(value)
    except (ValueError, httpx2.InvalidURL):
        return False
    is_http = parts.scheme in ("http", "https")
    return is_http and port != 0 and _HOST.fullmatch(parts.hostname or "") is not None


class ProviderConfig(BaseSettings):
    """The settings that fastgate needs to talk to one OIDC provider.

    Each value comes from an argument, or from an environment variable with
    the `FASTGATE_` prefix (for example `FASTGATE_ISSUER`). An argument wins.

    Attributes:
        issuer: The issuer URL of the provider, exactly as the provider publishes it.
        client_id: The client ID that the provider gave to this application.
        client_secret: The client secret that the provider gave to this application.
        redirect_uri: The URL that the provider sends the user back to after sign-in.
        scopes: The scopes to request, one in each item. They must include
            `openid`. In the environment, this is a JSON list.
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
        """Reject a value that is not an absolute HTTP or HTTPS URL that a request can use.

        This finds a mistake at startup, and not at the first sign-in: a
        variable that nothing replaced such as `${PORT}`, a placeholder such as
        `<tenant-id>`, a wrong port, white space, or a fragment. RFC 6749 does not
        permit a fragment in the redirect URI, and OIDC Discovery does not permit one
        in the issuer.

        The value stays as it is, because the issuer must be equal to the
        `iss` claim.
        """
        if not is_usable_url(value):
            raise ValueError(
                "must be an absolute URL that starts with https:// or http://, with a "
                "host name, with a port from 1 to 65535 if it has a port, and with no "
                "white space, no fragment (#), and no {, }, <, or > in it"
            )
        return value

    @field_validator("issuer")
    @classmethod
    def _refuse_query(cls, issuer: str) -> str:
        """Reject an issuer with a query, because the well-known path comes after the issuer."""
        if "?" in issuer:
            raise ValueError("must have no query (?) in it")
        return issuer

    @field_validator("client_id", "client_secret")
    @classmethod
    def _refuse_control_characters(cls, value: str | SecretStr) -> str | SecretStr:
        """Reject a line break and other control characters, which RFC 6749 does not permit.

        The value is not stripped, because the value in the deployment is
        wrong, and another tool that reads it fails too.
        """
        text = value.get_secret_value() if isinstance(value, SecretStr) else value
        if _CONTROL_CHARACTER.search(text):
            raise ValueError("must have no line break and no other control character in it")
        return value

    @field_validator("scopes")
    @classmethod
    def _check_scopes(cls, scopes: tuple[str, ...]) -> tuple[str, ...]:
        """Reject scopes without `openid`, because then there is no ID token.

        Each item is one scope, because the callback looks for `profile` and `email`
        in the tuple. The provider gets all of them with a space between two.
        """
        if any(scope.split() != [scope] for scope in scopes):
            raise ValueError("must have one scope in each item, with no white space in it")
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
