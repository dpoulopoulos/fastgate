"""Tests for a key set that has a key that fastgate cannot read."""

import logging
from typing import Any

import httpx2
import pytest
from conftest import ROTATED_KEY, SIGNING_KEY, FakeIdP, SignIn
from joserfc.jwk import ECKey

from fastgate import Provider

pytestmark = pytest.mark.anyio

GOOD_KEY = SIGNING_KEY.as_dict(private=False)
# A second key that is valid. Each case below damages it in one way.
_RSA = ROTATED_KEY.as_dict(private=False)
_EC = ECKey.generate_key("P-256", parameters={"kid": "key-2"}).as_dict(private=False)

UNREADABLE_KEYS: dict[str, Any] = {
    "unknown key type": {"kty": "AKP", "kid": "key-2", "alg": "ML-DSA-44", "pub": "AAAA"},
    "unknown curve": _EC | {"crv": "BP-256"},
    "no key type": {name: value for name, value in _RSA.items() if name != "kty"},
    "no modulus": {name: value for name, value in _RSA.items() if name != "n"},
    "unknown use": _RSA | {"use": "other"},
    "unknown key operation": {"kty": "RSA", "kid": "key-2", "key_ops": ["other"]}
    | {"n": _RSA["n"], "e": _RSA["e"]},
    "use is null": _RSA | {"use": None},
    "alg is null": _RSA | {"alg": None},
    "key type is a list": _RSA | {"kty": ["RSA"]},
    "modulus is not base64": _RSA | {"n": "é"},
    "not an object": "key-2",
}

EACH_UNREADABLE_KEY = pytest.mark.parametrize(
    "other_key", list(UNREADABLE_KEYS.values()), ids=list(UNREADABLE_KEYS)
)


@EACH_UNREADABLE_KEY
async def test_sign_in_works_with_a_key_that_fastgate_cannot_read(
    other_key: object, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """One key that fastgate cannot read does not stop the sign-in."""
    idp.jwks = {"keys": [other_key, GOOD_KEY]}
    assert (await browser.get(await sign_in())).status_code == 303
    assert (await browser.get("/me")).status_code == 200


@EACH_UNREADABLE_KEY
async def test_signing_keys_leave_out_a_key_that_fastgate_cannot_read(
    other_key: object, idp: FakeIdP, provider: Provider
) -> None:
    """The cache has only the keys that fastgate can read."""
    idp.jwks = {"keys": [other_key, GOOD_KEY]}
    assert await provider.signing_keys() == {"keys": [GOOD_KEY]}


async def test_ignored_key_is_logged_once(
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The warning comes when fastgate gets the keys, not at each sign-in."""
    idp.jwks = {"keys": [UNREADABLE_KEYS["unknown use"], GOOD_KEY]}
    for _ in range(2):
        assert (await browser.get(await sign_in())).status_code == 303
    [record] = [r for r in caplog.records if r.name == "fastgate"]
    assert record.levelno == logging.WARNING
    assert "'key-2'" in record.getMessage()
    assert "'use' must be one of" in record.getMessage()


async def test_keys_in_the_discovery_document_are_checked_too(
    idp: FakeIdP, provider: Provider
) -> None:
    """Authlib uses a `jwks` field of the discovery document as the key set."""
    idp.metadata["jwks"] = {"keys": [UNREADABLE_KEYS["unknown curve"], GOOD_KEY]}
    await provider.metadata()
    assert await provider.signing_keys() == {"keys": [GOOD_KEY]}


@EACH_UNREADABLE_KEY
async def test_callback_with_no_key_that_fastgate_can_read_is_a_bad_gateway(
    other_key: object, idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn
) -> None:
    """A set with only unreadable keys is an answer that fastgate cannot use."""
    idp.jwks = {"keys": [other_key]}
    response = await browser.get(await sign_in())
    assert response.status_code == 502
    assert response.json()["detail"]["error"] == "invalid_provider_response"
    assert (await browser.get("/me")).status_code == 401


async def test_unusable_jwks_field_does_not_stop_the_next_sign_in(
    idp: FakeIdP, provider: Provider
) -> None:
    """After the error, fastgate gets the keys from the `jwks_uri`."""
    idp.metadata["jwks"] = {"keys": [UNREADABLE_KEYS["unknown curve"]]}
    with pytest.raises(ValueError, match="no usable keys"):
        await provider.signing_keys()
    assert await provider.signing_keys() == idp.jwks
