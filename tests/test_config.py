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


@pytest.mark.parametrize(
    "scopes",
    [
        ("openid", "profile email"),
        ("openid", "openid profile email"),
        ("openid profile email",),
        ("openid", "email "),
        ("openid", ""),
    ],
)
def test_each_item_of_scopes_must_be_one_scope(
    make_config: MakeConfig, scopes: tuple[str, ...]
) -> None:
    """The callback looks for each scope as an item, so an item cannot hold two scopes."""
    with pytest.raises(ValidationError, match="one scope in each item") as error:
        make_config(scopes=scopes)
    assert [line["loc"] for line in error.value.errors()] == [("scopes",)]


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


@pytest.mark.parametrize(
    ("field", "value"),
    [
        # A variable that nothing replaced.
        ("issuer", "https://idp.example.com:${PORT}"),
        ("issuer", "https://${HOST}/realms/main"),
        ("issuer", "https://idp.example.com/realms/${REALM}"),
        ("issuer", "https://$HOST/realms/main"),
        ("issuer", "https://%HOST%/realms/main"),
        ("issuer", "https://idp.example.com:$PORT"),
        ("redirect_uri", "https://app.example.com:${PORT}/auth/callback"),
        ("redirect_uri", "https://${HOST}/auth/callback"),
        ("issuer", "https://idp.$DOMAIN/realms/main"),
        ("redirect_uri", "https://app.%DOMAIN%/auth/callback"),
        # A port that is not a number from 1 to 65535.
        ("issuer", "https://127.0.0.1:99999"),
        ("issuer", "https://idp.example.com:0"),
        ("issuer", "https://idp.example.com:http"),
        ("redirect_uri", "https://app.example.com:99999/auth/callback"),
        ("redirect_uri", "http://[::1]:99999/auth/callback"),
        # A fragment.
        ("redirect_uri", "https://app.example.com/auth/callback#top"),
        ("redirect_uri", "https://app.example.com/auth/callback#"),
        ("issuer", "https://idp.example.com/realms/main#top"),
        # A placeholder that nothing replaced.
        ("issuer", "https://login.microsoftonline.com/<tenant-id>/v2.0"),
        ("issuer", "https://<your-keycloak>/realms/main"),
        ("redirect_uri", "https://app.example.com/<path>/callback"),
        # White space inside.
        ("redirect_uri", "https://app.example.com/auth /callback"),
        ("redirect_uri", "https://app.example.com/auth\n/callback"),
        ("redirect_uri", "https://app.example.com/auth\t/callback"),
        ("redirect_uri", "https://app.example .com/auth/callback"),
        ("issuer", "https://idp.example.com/realms/my realm"),
        ("issuer", " https://idp.example.com"),
        # A host that is not a name or an address.
        ("issuer", "http://[::1"),
        # The HTTP client refuses these.
        ("issuer", "https://999.999.999.999"),
        ("redirect_uri", "https://app.example.com/auth/\x00callback"),
    ],
)
def test_urls_must_be_usable(field: str, value: str, make_config: MakeConfig) -> None:
    """A URL that no request can use stops the application at startup, with a clear error."""
    with pytest.raises(ValidationError, match=field) as error:
        make_config(**{field: value})
    assert "must be an absolute URL" in str(error.value)
    assert error.value.error_count() == 1


@pytest.mark.parametrize(
    "value",
    [
        "http://localhost:8080/realms/main",
        "http://[::1]:8080",
        "http://[fe80::1%25eth0]:8080",
        "https://müller.example",
        "http://key_cloak:8080/realms/a",
        "https://idp.example.com/realms/my%20realm",
        "https://xn--mller-kva.example:8443/",
        "https://192.0.2.1:65535/callback",
    ],
)
@pytest.mark.parametrize("field", ["issuer", "redirect_uri"])
def test_correct_urls_stay_accepted(field: str, value: str, make_config: MakeConfig) -> None:
    """The check does not refuse a local, international, or IPv6 host, and keeps the value."""
    assert getattr(make_config(**{field: value}), field) == value


def test_redirect_uri_with_a_query_stays_accepted(make_config: MakeConfig) -> None:
    """RFC 6749 permits a query in the redirect URI."""
    value = "https://app.example.com/auth/callback?tenant=a&x=1"
    assert make_config(redirect_uri=value).redirect_uri == value


@pytest.mark.parametrize(
    "value",
    [
        "https://idp.example.com/realms/main?tenant=a",
        "https://idp.example.com/realms/main?",
    ],
)
def test_issuer_must_have_no_query(value: str, make_config: MakeConfig) -> None:
    """The well-known path comes after the issuer, so a query would take the path in."""
    with pytest.raises(ValidationError, match="issuer") as error:
        make_config(issuer=value)
    assert "must have no query" in str(error.value)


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


@pytest.mark.parametrize("character", ["\n", "\r\n", "\t", "\x00", "\x1f", "\x7f"])
@pytest.mark.parametrize("field", ["client_id", "client_secret"])
def test_client_values_must_have_no_control_characters(
    field: str, character: str, make_config: MakeConfig
) -> None:
    """A line break at the end of a value from a file stops the application at startup."""
    with pytest.raises(ValidationError, match=field) as error:
        make_config(**{field: SECRET + character})
    assert "control character" in str(error.value)
    assert SECRET[-8:] not in error_text(error.value)
    assert SECRET[:8] not in error_text(error.value)


@pytest.mark.parametrize("field", ["client_id", "client_secret"])
def test_line_break_from_the_environment_is_refused(
    field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The line break stays in the value of a variable, so it is also refused there."""
    for name, value in REQUIRED_VARIABLES.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv(f"FASTGATE_{field.upper()}", f"{SECRET}\n")
    with pytest.raises(ValidationError, match=field) as error:
        ProviderConfig()  # type: ignore[call-arg]
    assert SECRET[-8:] not in error_text(error.value)


@pytest.mark.parametrize("value", ["sécret", " my-secret "])
def test_other_characters_stay_in_the_client_secret(value: str, make_config: MakeConfig) -> None:
    """Only control characters are refused, and the value does not change."""
    assert make_config(client_secret=value).client_secret.get_secret_value() == value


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
