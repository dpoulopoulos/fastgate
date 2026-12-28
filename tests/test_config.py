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


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("issuer", "idp.example.com"),
        ("issuer", "https://idp.example.com\n"),
        ("issuer", "http://[abc"),
        ("redirect_uri", "/auth/callback"),
        ("redirect_uri", "app.example.com/auth/callback"),
        ("issuer", "ftp://idp.example.com"),
        ("issuer", "//idp.example.com"),
        ("issuer", "https://"),
        ("issuer", "https:///callback"),
        ("redirect_uri", "ftp://idp.example.com"),
        ("redirect_uri", "//idp.example.com"),
        ("redirect_uri", "https://"),
        ("redirect_uri", "https:///callback"),
    ],
)
def test_urls_must_be_absolute(field: str, value: str, make_config: MakeConfig) -> None:
    """A wrong URL stops the application at startup, and not at the first sign-in."""
    with pytest.raises(ValidationError, match=field):
        make_config(**{field: value})


SECRET = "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34"
REQUIRED_VARIABLES = {
    "FASTGATE_ISSUER": "https://idp.example.com",
    "FASTGATE_CLIENT_ID": "my-client",
    "FASTGATE_CLIENT_SECRET": SECRET,
    "FASTGATE_REDIRECT_URI": "https://app.example.com/auth/callback",
}


def error_text(error: ValidationError) -> str:
    """Return all the text of a validation error that can go to a log."""
    return f"{error}\n{error!r}\n{error.errors()}\n{error.json()}"


@pytest.mark.parametrize(
    "missing", [n for n in REQUIRED_VARIABLES if n != "FASTGATE_CLIENT_SECRET"]
)
def test_error_for_a_missing_variable_hides_the_client_secret(
    missing: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing setting stops the application, and the error goes to a log that many can read."""
    for name, value in REQUIRED_VARIABLES.items():
        if name != missing:
            monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError) as error:
        ProviderConfig()  # type: ignore[call-arg]
    assert missing.removeprefix("FASTGATE_").lower() in str(error.value)
    assert SECRET[-8:] not in error_text(error.value)
    assert SECRET[:8] not in error_text(error.value)


def test_error_for_a_wrong_argument_hides_the_client_secret(make_config: MakeConfig) -> None:
    """A wrong value next to the secret does not show the secret."""
    with pytest.raises(ValidationError) as error:
        make_config(client_secret=SECRET, scopes=("profile",))
    assert SECRET[-8:] not in error_text(error.value)


def test_error_for_an_empty_variable_names_the_field(monkeypatch: pytest.MonkeyPatch) -> None:
    """The error still says which setting is wrong, and why."""
    for name, value in REQUIRED_VARIABLES.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("FASTGATE_SCOPES", '["profile"]')
    with pytest.raises(ValidationError, match="scopes") as error:
        ProviderConfig()  # type: ignore[call-arg]
    assert "openid" in str(error.value)
