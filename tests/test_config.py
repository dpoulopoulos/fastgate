"""Tests for the provider configuration."""

from collections.abc import Callable

import pytest
from pydantic import ValidationError

from fastgate import ProviderConfig

MakeConfig = Callable[..., ProviderConfig]


def test_config_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without arguments, the values come from the `FASTGATE_` variables."""
    monkeypatch.setenv("FASTGATE_ISSUER", "https://idp.example.com")
    monkeypatch.setenv("FASTGATE_CLIENT_ID", "my-client")
    monkeypatch.setenv("FASTGATE_CLIENT_SECRET", "my-secret")
    monkeypatch.setenv("FASTGATE_REDIRECT_URI", "https://app.example.com/auth/callback")
    config = ProviderConfig()  # type: ignore[call-arg]
    assert config.issuer == "https://idp.example.com"
    assert config.client_id == "my-client"
    assert config.client_secret.get_secret_value() == "my-secret"
    assert config.redirect_uri == "https://app.example.com/auth/callback"


def test_scopes_come_from_the_environment_as_json(
    monkeypatch: pytest.MonkeyPatch, make_config: MakeConfig
) -> None:
    """`FASTGATE_SCOPES` is a JSON list."""
    monkeypatch.setenv("FASTGATE_SCOPES", '["openid", "groups"]')
    assert make_config().scopes == ("openid", "groups")


def test_arguments_win_over_the_environment(
    monkeypatch: pytest.MonkeyPatch, make_config: MakeConfig
) -> None:
    """A value given in code replaces the environment variable."""
    monkeypatch.setenv("FASTGATE_CLIENT_ID", "from-env")
    assert make_config(client_id="from-code").client_id == "from-code"


def test_missing_values_are_an_error() -> None:
    """A required value that is not given anywhere is a configuration error."""
    with pytest.raises(ValidationError, match="issuer"):
        ProviderConfig()  # type: ignore[call-arg]


def test_default_scopes_request_the_basic_profile(make_config: MakeConfig) -> None:
    """The default scopes are `openid`, `profile`, and `email`."""
    assert make_config().scopes == ("openid", "profile", "email")


def test_config_is_immutable(make_config: MakeConfig) -> None:
    """A configuration cannot change after creation."""
    config = make_config()
    with pytest.raises(ValidationError, match="frozen"):
        config.issuer = "https://evil.example.com"


def test_repr_hides_the_client_secret(make_config: MakeConfig) -> None:
    """The client secret does not show in logs or tracebacks."""
    config = make_config()
    assert "my-secret" not in repr(config)
    assert "my-secret" not in config.model_dump_json()


def test_discovery_url_is_built_from_the_issuer(make_config: MakeConfig) -> None:
    """The discovery URL is the issuer plus the well-known path."""
    assert make_config().discovery_url == "https://idp.example.com/.well-known/openid-configuration"


def test_discovery_url_handles_a_trailing_slash(make_config: MakeConfig) -> None:
    """An issuer with a trailing slash does not give a double slash."""
    config = make_config(issuer="https://idp.example.com/")
    assert config.discovery_url == "https://idp.example.com/.well-known/openid-configuration"


def test_scopes_must_include_openid(make_config: MakeConfig) -> None:
    """Without the `openid` scope, the provider does not return an ID token."""
    with pytest.raises(ValidationError, match="openid"):
        make_config(scopes=("profile",))


@pytest.mark.parametrize("field", ["issuer", "client_id", "client_secret", "redirect_uri"])
def test_required_fields_cannot_be_empty(field: str, make_config: MakeConfig) -> None:
    """An empty required field is a configuration error."""
    with pytest.raises(ValidationError, match=field):
        make_config(**{field: ""})
