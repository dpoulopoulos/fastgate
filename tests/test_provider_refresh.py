"""Tests for the refresh of the provider metadata and the signing keys."""

import asyncio
import logging
from collections.abc import Callable

import anyio
import httpx2
import pytest
from conftest import (
    NO_KID_KEY,
    OTHER_KEY,
    OTHER_NO_KID_KEY,
    ROTATED_KEY,
    SIGNING_KEY,
    Clock,
    FakeIdP,
    SignIn,
)
from joserfc.jwk import RSAKey

from fastgate import Provider

pytestmark = pytest.mark.anyio

DAY = 24 * 60 * 60


async def test_metadata_is_not_fetched_again_before_one_day(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """The cache is good for 24 hours."""
    await provider.metadata()
    clock.advance(DAY - 1)
    await provider.metadata()
    assert idp.calls == [idp.discovery_url]


async def test_metadata_is_fetched_again_after_one_day(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """After 24 hours, a change at the provider reaches fastgate."""
    await provider.metadata()
    clock.advance(DAY)
    idp.metadata["userinfo_endpoint"] = "https://idp.example.com/userinfo-2"
    assert await provider.metadata() == idp.metadata
    assert idp.calls == [idp.discovery_url, idp.discovery_url]


async def test_metadata_is_fetched_only_once_after_one_day(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A refresh starts a new 24 hours."""
    await provider.metadata()
    clock.advance(DAY)
    await provider.metadata()
    clock.advance(DAY - 1)
    await provider.metadata()
    assert idp.calls == [idp.discovery_url, idp.discovery_url]


async def test_signing_keys_are_fetched_again_after_one_day(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """The refresh also gets the new signing keys."""
    await provider.signing_keys()
    clock.advance(DAY)
    idp.use_key(ROTATED_KEY)
    assert await provider.signing_keys() == idp.jwks


async def test_field_that_the_provider_removed_does_not_stay(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """The new document replaces the old one. fastgate does not add the two together."""
    await provider.metadata()
    clock.advance(DAY)
    del idp.metadata["userinfo_endpoint"]
    assert "userinfo_endpoint" not in await provider.metadata()


async def test_refresh_keeps_the_auth_method_up_to_date(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A provider that changes its auth methods gets the secret in the new way."""
    await provider.metadata()
    clock.advance(DAY)
    idp.metadata["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    await provider.metadata()
    assert provider.client.client_kwargs["token_endpoint_auth_method"] == "client_secret_post"


async def test_sign_in_works_one_day_after_the_token_endpoint_moves(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A new URL in a correct discovery document does not need a restart."""
    assert (await browser.get(await sign_in())).status_code == 303
    idp.move_token_endpoint()
    assert (await browser.get(await sign_in())).status_code == 502
    clock.advance(DAY)
    assert (await browser.get(await sign_in())).status_code == 303


@pytest.mark.parametrize(
    ("old_key", "new_key"),
    [(NO_KID_KEY, OTHER_NO_KID_KEY), (SIGNING_KEY, OTHER_KEY)],
    ids=["no key ID", "same key ID"],
)
async def test_sign_in_works_one_day_after_a_key_change_that_no_key_id_shows(
    old_key: RSAKey,
    new_key: RSAKey,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    clock: Clock,
) -> None:
    """Without a new key ID, only the refresh tells fastgate about the new key."""
    idp.use_key(old_key)
    assert (await browser.get(await sign_in())).status_code == 303
    idp.use_key(new_key)
    clock.advance(DAY)
    assert (await browser.get(await sign_in())).status_code == 303
    assert (await browser.get("/me")).status_code == 200


@pytest.mark.parametrize(
    "url",
    [
        "https://idp.example.com:99999/token",
        "https:///token",
        "https://${HOST}/token",
        None,
    ],
    ids=["wrong port", "no host", "variable", "no endpoint"],
)
async def test_sign_in_continues_when_the_new_token_endpoint_is_not_usable(
    url: str | None,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    clock: Clock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A refresh that brings a wrong endpoint keeps the one that works."""
    assert (await browser.get(await sign_in())).status_code == 303
    clock.advance(DAY)
    if url is None:
        del idp.metadata["token_endpoint"]
    else:
        idp.metadata["token_endpoint"] = url
    assert (await browser.get(await sign_in())).status_code == 303
    assert [record.levelname for record in caplog.records] == ["WARNING"]


async def test_login_works_when_the_provider_is_down_at_the_refresh(
    idp: FakeIdP, browser: httpx2.AsyncClient, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    """The sign-in continues with the old metadata, and fastgate writes a warning."""
    assert (await browser.get("/auth/login")).status_code == 302
    clock.advance(DAY)
    idp.down = True
    response = await browser.get("/auth/login")
    assert response.status_code == 302
    assert response.headers["location"].startswith(idp.authorize_url)
    (record,) = caplog.records
    assert record.name == "fastgate"
    assert record.levelno == logging.WARNING
    assert record.exc_info is not None


async def test_sign_in_works_when_the_provider_gives_no_metadata_at_the_refresh(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """A discovery URL that fails does not stop a sign-in that the other endpoints can do."""
    assert (await browser.get(await sign_in())).status_code == 303
    clock.advance(DAY)
    idp.responses[idp.discovery_url] = httpx2.Response(503)
    assert (await browser.get(await sign_in())).status_code == 303


async def test_keys_request_that_fails_at_the_refresh_is_logged_as_a_warning(
    idp: FakeIdP, provider: Provider, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    """The operator can see that the keys are old, also if the discovery request worked."""
    await provider.signing_keys()
    clock.advance(DAY)
    idp.responses[idp.jwks_url] = httpx2.Response(503)
    await provider.metadata()
    (record,) = caplog.records
    assert record.name == "fastgate"
    assert record.levelno == logging.WARNING
    assert record.exc_info is not None
    assert isinstance(record.exc_info[1], httpx2.HTTPStatusError)


async def test_only_one_visitor_starts_the_refresh(
    idp: FakeIdP, provider: Provider, browser: httpx2.AsyncClient, clock: Clock
) -> None:
    """The other visitors do not wait for a slow provider, and send it no requests."""

    async def slow_provider(request: httpx2.Request) -> httpx2.Response:
        await asyncio.sleep(0.05)
        return idp.handle(request)

    await browser.get("/auth/login")
    clock.advance(DAY)
    provider.client.client_kwargs["transport"] = httpx2.MockTransport(slow_provider)
    responses = await asyncio.gather(*(browser.get("/auth/login") for _ in range(20)))
    assert [response.status_code for response in responses] == [302] * 20
    assert idp.calls == [idp.discovery_url, idp.discovery_url]


async def test_failed_refresh_is_tried_again_after_one_minute(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A provider that is down does not get a request for each visitor."""
    await provider.metadata()
    clock.advance(DAY)
    idp.down = True
    await provider.metadata()
    clock.advance(59)
    await provider.metadata()
    assert idp.calls == [idp.discovery_url, idp.discovery_url]
    idp.down = False
    clock.advance(1)
    await provider.metadata()
    assert idp.calls == [idp.discovery_url, idp.discovery_url, idp.discovery_url]


@pytest.mark.parametrize(
    ("field", "wrong_value"),
    [
        ("token_endpoint", "http://idp.example.com/token"),
        ("issuer", "https://evil.example.com"),
        ("jwks_uri", None),
        ("token_endpoint_auth_methods_supported", ["private_key_jwt"]),
    ],
    ids=["cleartext endpoint", "another issuer", "no keys URL", "unsupported auth method"],
)
async def test_refresh_does_not_replace_correct_metadata_with_wrong_metadata(
    field: str, wrong_value: object, idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A document that fastgate refuses at the refresh does not remove the good one."""
    correct = await provider.metadata()
    clock.advance(DAY)
    # The document also lists another auth method, which must not stay either.
    idp.metadata["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    idp.metadata[field] = wrong_value
    assert await provider.metadata() == correct
    assert provider.client.client_kwargs["token_endpoint_auth_method"] == "client_secret_basic"


@pytest.mark.parametrize(
    "answer",
    [httpx2.Response(503), httpx2.Response(200, json={"keys": []})],
    ids=["keys URL fails", "no keys"],
)
async def test_refresh_keeps_the_old_keys_when_it_gets_no_new_ones(
    answer: httpx2.Response, idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A wrong keys answer at the refresh does not remove the keys that work."""
    keys = await provider.signing_keys()
    clock.advance(DAY)
    idp.responses[idp.jwks_url] = answer
    assert await provider.signing_keys() == keys


async def test_keys_that_the_refresh_did_not_get_are_fetched_after_one_minute(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A keys request that fails at the refresh does not leave old keys for one more day."""
    await provider.signing_keys()
    clock.advance(DAY)
    idp.use_key(ROTATED_KEY)
    idp.responses[idp.jwks_url] = httpx2.Response(503)
    await provider.signing_keys()
    del idp.responses[idp.jwks_url]
    clock.advance(60)
    assert await provider.signing_keys() == idp.jwks


@pytest.mark.parametrize("slow", ["discovery_url", "jwks_url"])
async def test_cancelled_refresh_is_tried_again_after_one_minute(
    slow: str, idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A visitor whose request is cancelled does not keep the old keys for one more day."""
    request_of_the_visitor = anyio.CancelScope()

    async def no_answer(request: httpx2.Request) -> httpx2.Response:
        if str(request.url) == getattr(idp, slow):
            request_of_the_visitor.cancel()
            await anyio.sleep_forever()
        return idp.handle(request)

    await provider.signing_keys()
    clock.advance(DAY)
    idp.use_key(ROTATED_KEY)
    settings = provider.client.client_kwargs
    transport, settings["transport"] = settings["transport"], httpx2.MockTransport(no_answer)
    with request_of_the_visitor:
        await provider.metadata()
    assert request_of_the_visitor.cancelled_caught
    settings["transport"] = transport
    clock.advance(60)
    assert await provider.signing_keys() == idp.jwks


KEY_CHANGES = pytest.mark.parametrize(
    ("old_key", "new_key"),
    [(NO_KID_KEY, OTHER_NO_KID_KEY), (SIGNING_KEY, OTHER_KEY)],
    ids=["no key ID", "same key ID"],
)


@KEY_CHANGES
async def test_sign_in_works_one_minute_after_a_key_change_that_no_key_id_shows(
    old_key: RSAKey,
    new_key: RSAKey,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    clock: Clock,
) -> None:
    """A wrong signature makes fastgate fetch the keys again and check one more time."""
    idp.use_key(old_key)
    assert (await browser.get(await sign_in())).status_code == 303
    idp.use_key(new_key)
    clock.advance(60)
    assert (await browser.get(await sign_in())).status_code == 303
    assert idp.calls.count(idp.jwks_url) == 2


@KEY_CHANGES
async def test_keys_are_not_fetched_again_before_one_minute(
    old_key: RSAKey,
    new_key: RSAKey,
    idp: FakeIdP,
    browser: httpx2.AsyncClient,
    sign_in: SignIn,
    clock: Clock,
) -> None:
    """Wrong signatures cannot make fastgate send a keys request for each sign-in."""
    idp.use_key(old_key)
    assert (await browser.get(await sign_in())).status_code == 303
    idp.use_key(new_key)
    clock.advance(59)
    response = await browser.get(await sign_in())
    assert response.status_code == 400
    assert response.json()["detail"]["error"] == "bad_signature"
    assert idp.calls.count(idp.jwks_url) == 1


async def test_wrong_claim_does_not_make_fastgate_fetch_the_keys_again(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """New keys cannot correct a token for another client, so only a wrong signature does this."""
    assert (await browser.get(await sign_in())).status_code == 303
    clock.advance(120)
    idp.claims["aud"] = "other-client"
    assert (await browser.get(await sign_in())).status_code == 400
    assert idp.calls.count(idp.jwks_url) == 1


async def test_token_with_a_key_of_another_person_is_refused_after_the_second_fetch(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """The new fetch gives the same keys, so the wrong signature stays wrong."""
    assert (await browser.get(await sign_in())).status_code == 303
    await browser.post("/auth/logout")
    clock.advance(60)
    idp.signing_key = OTHER_KEY
    for _ in range(2):
        response = await browser.get(await sign_in())
        assert response.status_code == 400
        assert response.json()["detail"]["error"] == "bad_signature"
    assert idp.calls.count(idp.jwks_url) == 2
    assert (await browser.get("/me")).status_code == 401


async def test_keys_request_that_fails_after_a_wrong_signature_is_a_bad_gateway(
    idp: FakeIdP, browser: httpx2.AsyncClient, sign_in: SignIn, clock: Clock
) -> None:
    """Without the new keys, fastgate cannot tell if the signature is wrong."""
    assert (await browser.get(await sign_in())).status_code == 303
    await browser.post("/auth/logout")
    idp.use_key(OTHER_KEY)
    idp.responses[idp.jwks_url] = httpx2.Response(503)
    clock.advance(60)
    statuses = [(await browser.get(await sign_in())).status_code for _ in range(2)]
    # The second sign-in is inside the minute, so fastgate does not fetch again.
    assert statuses == [502, 400]
    assert idp.calls.count(idp.jwks_url) == 2
    assert (await browser.get("/me")).status_code == 401


async def sign_ins_at_the_same_moment(
    idp: FakeIdP, make_browser: Callable[[], httpx2.AsyncClient], count: int = 10
) -> list[httpx2.Response]:
    """Let `count` users finish a sign-in at once, and return the callback answers."""
    responses: list[httpx2.Response] = []
    browsers = [make_browser() for _ in range(count)]
    callback_urls = [
        idp.authorize((await browser.get("/auth/login")).headers["location"])
        for browser in browsers
    ]

    async def finish(browser: httpx2.AsyncClient, url: str) -> None:
        responses.append(await browser.get(url))

    async with anyio.create_task_group() as task_group:
        for browser, url in zip(browsers, callback_urls, strict=True):
            task_group.start_soon(finish, browser, url)
    for browser in browsers:
        await browser.aclose()
    return responses


def delay_the_keys(idp: FakeIdP, provider: Provider) -> None:
    """Answer a keys request only after each other request can go no further."""

    async def handle(request: httpx2.Request) -> httpx2.Response:
        if str(request.url) == idp.jwks_url:
            await anyio.wait_all_tasks_blocked()
        return idp.handle(request)

    provider.client.client_kwargs["transport"] = httpx2.MockTransport(handle)


@pytest.mark.parametrize(
    ("old_key", "new_key"),
    [(SIGNING_KEY, ROTATED_KEY), (SIGNING_KEY, OTHER_KEY), (NO_KID_KEY, OTHER_NO_KID_KEY)],
    ids=["new key ID", "same key ID", "no key ID"],
)
async def test_sign_ins_at_the_same_moment_work_after_a_key_change(
    old_key: RSAKey,
    new_key: RSAKey,
    idp: FakeIdP,
    provider: Provider,
    make_browser: Callable[[], httpx2.AsyncClient],
    clock: Clock,
) -> None:
    """The sign-ins wait for the request for the new keys, which is sent only one time."""
    idp.use_key(old_key)
    await sign_ins_at_the_same_moment(idp, make_browser, count=1)
    delay_the_keys(idp, provider)
    idp.use_key(new_key)
    clock.advance(60)
    responses = await sign_ins_at_the_same_moment(idp, make_browser)
    assert [response.status_code for response in responses] == [303] * 10
    assert idp.calls.count(idp.jwks_url) == 2


@pytest.mark.parametrize(
    ("new_key", "error"),
    [(ROTATED_KEY, "invalid_key_id"), (OTHER_KEY, "bad_signature")],
    ids=["new key ID", "same key ID"],
)
async def test_sign_ins_that_wait_do_not_repeat_a_keys_request_that_fails(
    new_key: RSAKey,
    error: str,
    idp: FakeIdP,
    provider: Provider,
    make_browser: Callable[[], httpx2.AsyncClient],
    clock: Clock,
) -> None:
    """One sign-in gets the failure of the request. The others check the old keys."""
    await sign_ins_at_the_same_moment(idp, make_browser, count=1)
    delay_the_keys(idp, provider)
    idp.use_key(new_key)
    idp.responses[idp.jwks_url] = httpx2.Response(503)
    clock.advance(60)
    responses = await sign_ins_at_the_same_moment(idp, make_browser)
    assert sorted(response.status_code for response in responses) == [400] * 9 + [502]
    assert {r.json()["detail"]["error"] for r in responses if r.status_code == 400} == {error}
    assert idp.calls.count(idp.jwks_url) == 2


async def test_refresh_with_no_usable_keys_keeps_the_old_keys(
    idp: FakeIdP, provider: Provider, clock: Clock
) -> None:
    """A `jwks` field and a keys answer that fastgate cannot use do not remove the old keys."""
    old_keys = await provider.signing_keys()
    clock.advance(DAY)
    idp.metadata["jwks"] = idp.jwks = {"keys": []}
    with pytest.raises(ValueError, match="no usable keys"):
        await provider.signing_keys()
    assert await provider.signing_keys() == old_keys
    assert idp.calls.count(idp.jwks_url) == 2


async def test_refresh_that_the_provider_refuses_is_logged_with_the_status(
    idp: FakeIdP, provider: Provider, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    """The cause is the status, and not a field that the error answer does not have."""
    await provider.metadata()
    clock.advance(DAY)
    idp.responses[idp.discovery_url] = httpx2.Response(429, json={"message": "Too many requests"})
    await provider.metadata()
    (record,) = caplog.records
    assert record.exc_info is not None
    assert isinstance(record.exc_info[1], httpx2.HTTPStatusError)
