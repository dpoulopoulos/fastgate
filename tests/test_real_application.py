"""Tests for the parts that each real application uses, and that the other tests replace.

The other tests give `Provider` a mock transport, and send only HTTP requests
to the application. Here, `Provider` uses its default HTTP client with a real
HTTP server on `localhost`, and the application starts as a server starts it.
"""

import datetime
import ipaddress
import ssl
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx2
import pytest
from conftest import FakeIdP, make_app, open_browser
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from starlette.testclient import TestClient

from fastgate import Provider, ProviderConfig


class LocalIdP(FakeIdP):
    """A fake provider behind a real HTTP server on `localhost`.

    Attributes:
        server: The HTTP server. Its port is free, and the system selected it.
    """

    def __init__(self, tls: ssl.SSLContext | None = None) -> None:
        """Start to listen on a free port.

        Args:
            tls: The TLS context of an HTTPS server. Without it, the issuer
                uses plain HTTP, as a local provider does.
        """
        idp = self

        class Handler(BaseHTTPRequestHandler):
            """Give each HTTP request to the fake provider, and send its answer back."""

            def do_GET(self) -> None:
                self._answer()

            def do_POST(self) -> None:
                self._answer()

            def _answer(self) -> None:
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                request = httpx2.Request(
                    self.command,
                    f"{idp.issuer}{self.path}",
                    headers=dict(self.headers.items()),
                    content=body,
                )
                response = idp.handle(request)
                self.send_response(response.status_code)
                self.send_header("content-type", response.headers.get("content-type", ""))
                self.send_header("content-length", str(len(response.content)))
                self.end_headers()
                self.wfile.write(response.content)

            def log_message(self, format: str, *args: object) -> None:
                """Write nothing. The fake provider counts the requests itself."""

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        scheme = "http"
        if tls is not None:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
            scheme = "https"
        super().__init__(issuer=f"{scheme}://127.0.0.1:{self.server.server_port}")


@contextmanager
def _serving(idp: LocalIdP) -> Iterator[LocalIdP]:
    """Answer the requests to the fake provider until the block ends."""
    thread = threading.Thread(target=idp.server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield idp
    finally:
        idp.server.shutdown()
        idp.server.server_close()
        thread.join()


@pytest.fixture
def no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the requests to `localhost` away from a proxy of the machine that runs the tests."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")


@pytest.fixture
def local_idp(no_proxy: None) -> Iterator[LocalIdP]:
    """Return a fake provider that answers real HTTP requests on `localhost`."""
    with _serving(LocalIdP()) as idp:
        yield idp


def _self_signed_context(folder: Path) -> ssl.SSLContext:
    """Return the TLS context of a server with a certificate that no client trusts.

    The certificate is correct in all other ways: it is for `127.0.0.1`, and
    it is valid now.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([address]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = folder / "server.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    return context


@pytest.fixture
def untrusted_idp(no_proxy: None, tmp_path: Path) -> Iterator[LocalIdP]:
    """Return a fake provider with HTTPS and a certificate that nobody trusts."""
    with _serving(LocalIdP(tls=_self_signed_context(tmp_path))) as idp:
        yield idp


@pytest.mark.anyio
@pytest.mark.parametrize("claims_from_userinfo", [False, True], ids=["ID token", "UserInfo"])
async def test_sign_in_with_the_default_http_client(
    claims_from_userinfo: bool, local_idp: LocalIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """A provider with no `transport`, as in the quick start, signs a user in over real HTTP."""
    if claims_from_userinfo:
        local_idp.claims.update(email=None, name=None)
    provider = Provider(make_config(issuer=local_idp.issuer))
    async with open_browser(make_app(provider)) as c:
        response = await c.get("/auth/login")
        assert response.status_code == 302
        response = await c.get(local_idp.authorize(response.headers["location"]))
        assert response.status_code == 303
        user = (await c.get("/me")).json()
    assert user["id"] == "user-1"
    assert user["issuer"] == local_idp.issuer
    assert user["email"] == "ada@example.com"
    expected = [local_idp.discovery_url, local_idp.token_url, local_idp.jwks_url]
    assert local_idp.calls == expected + [local_idp.userinfo_url] * claims_from_userinfo


@pytest.mark.anyio
async def test_provider_with_an_untrusted_certificate_is_refused(
    untrusted_idp: LocalIdP, make_config: Callable[..., ProviderConfig]
) -> None:
    """A person on the network cannot take the place of the provider."""
    provider = Provider(make_config(issuer=untrusted_idp.issuer))
    async with open_browser(make_app(provider)) as c:
        response = await c.get("/auth/login")
    assert response.status_code == 502
    assert response.json()["detail"]["error"] == "provider_unavailable"
    assert untrusted_idp.calls == []


@pytest.mark.parametrize("session_options", [{}, {"idle_timeout": 900}], ids=["default", "idle"])
def test_application_starts_and_stops(session_options: dict[str, int], provider: Provider) -> None:
    """The startup and the shutdown of the server go through the session middleware.

    These messages are not HTTP requests, so they have no session.
    """
    events: list[str] = []

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        events.append("startup")
        yield
        events.append("shutdown")

    app = make_app(provider, **session_options)
    app.router.lifespan_context = lifespan
    with TestClient(app, base_url="https://app.example.com") as client:
        assert events == ["startup"]
        assert client.get("/me").status_code == 401
    assert events == ["startup", "shutdown"]
