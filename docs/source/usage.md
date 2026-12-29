# <span class="fa fa-book"></span> Usage

This page shows you how to use fastgate after the [Quick Start](quickstart.md).

## The Routes

`create_router` returns a router with three routes. You select the prefix when you include the
router. With the prefix `/auth`, the routes are:

| Route | What it does |
| --- | --- |
| `GET /auth/login` | Sends the user to the provider to sign in. |
| `GET /auth/callback` | Receives the user back from the provider, and signs the user in. |
| `POST /auth/logout` | Signs the user out. |

```python
from fastgate import Provider, ProviderConfig, create_router

provider = Provider(ProviderConfig())
app.include_router(create_router(provider), prefix="/auth")
```

```{note}
The path of the callback route must match the `redirect_uri` in your configuration. With the prefix
`/auth`, the redirect URI ends with `/auth/callback`.
```

## Protect a Route

Use the `current_user` dependency. It gives the signed-in user to your route handler. If nobody is
signed in, it responds with the status 401, and your handler does not run.

```python
from typing import Annotated

from fastapi import Depends

from fastgate import User, current_user


@app.get("/me")
async def me(user: Annotated[User, Depends(current_user)]) -> User:
    return user
```

To protect many routes at the same time, add the dependency to a router:

```python
from fastapi import APIRouter, Depends

from fastgate import current_user

private = APIRouter(dependencies=[Depends(current_user)])


@private.get("/reports")
async def reports() -> list[str]:
    return ["Report 1", "Report 2"]


app.include_router(private)
```

### Forms on a Different Subdomain

The session cookie is `SameSite=Lax`. Thus a browser does not send it with a form on a different
site. It does not protect from a different subdomain: for a browser, `evil.example.com` and
`app.example.com` are the same site. A person who controls a subdomain can put a form there that
sends a `POST` to your application, without a click. The browser sends the cookie, and
`current_user` accepts the request as the signed-in user. CORS does not stop a form.

This applies to a route that reads a form, or that needs no body. A form cannot send JSON, so it
cannot use a route that requires a JSON body. Add a check to each route that changes something and
does not require a JSON body:

```python
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from fastgate import User, current_user


async def same_origin(request: Request) -> None:
    """Refuse a request that a page of a different origin sent."""
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise HTTPException(status_code=403, detail="The request came from a different origin")


@app.post("/subscription/cancel", dependencies=[Depends(same_origin)])
async def cancel_subscription(user: Annotated[User, Depends(current_user)]) -> dict[str, str]:
    return {"cancelled_for": user.id}
```

A browser sets the
[`Sec-Fetch-Site`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)
header, and a page cannot change it. The check does not use the `Origin` header, because a browser
can send `Origin: null` with a form of your own application, for example with
`Referrer-Policy: no-referrer`.

The check accepts a request without the header, because a client that is not a browser does not send
it. An old browser does not send it, and no browser sends it with plain HTTP, except to
`localhost`. The check does not protect those requests, so use HTTPS.

The check also refuses a front end on a different subdomain, for example `ui.example.com` for an
application at `api.example.com`. Do not add it to a route that such a front end uses.

A `GET` route must not change anything. A browser sends the cookie when a user follows a link to your
application, from each site.

### WebSocket Routes

`current_user` also protects a WebSocket route. Use it in the same two ways:

```python
from typing import Annotated

from fastapi import Depends, WebSocket, WebSocketException

from fastgate import User, current_user

ALLOWED_ORIGINS = {"https://app.example.com"}


@app.websocket("/ws")
async def ws(websocket: WebSocket, user: Annotated[User, Depends(current_user)]) -> None:
    if websocket.headers.get("origin") not in ALLOWED_ORIGINS:
        raise WebSocketException(code=1008)
    await websocket.accept()
    await websocket.send_text(f"Hello, {user.name}")
```

If nobody is signed in, the connection does not open, and the browser gets the status 401.

Check the `Origin` header before you accept the connection, as the example does. `current_user` does
not check it. The browser also sends the session cookie when a page on a different subdomain of your
site opens the connection, and CORS does not apply to a WebSocket. Without the check, that page can
use the connection as the signed-in user. Put the origins of your own pages in `ALLOWED_ORIGINS`.

fastgate checks the user only when the connection opens. A connection that is open stays open after
the session ends or the user signs out. If this is important for you, close the connection after a
time limit.

Do not read the user from `websocket.session` directly. That skips the checks of `current_user`.

## The User

A `User` has five fields:

| Field | Type | Description |
| --- | --- | --- |
| `id` | `str` | The subject (`sub`) of the ID token. It is unique for one provider only. |
| `issuer` | `str` | The issuer (`iss`) of the ID token. It is the provider that signed the user in. |
| `email` | `str` or `None` | The email address, if the provider sent it. |
| `name` | `str` or `None` | The full name, if the provider sent it. |
| `email_verified` | `bool` or `None` | If the provider verified that the user owns the email address. `None` means that the provider did not say. |

Some providers do not put the email and the name in the ID token. Then fastgate gets them from the
UserInfo endpoint of the provider. This is one more request, and fastgate makes it only when a value
is missing and you requested its scope (`email` or `profile`).

```{note}
Use `issuer` and `id` together to recognize a user in your database. An email address or a name can
change. Two providers can give the same `id` to two different persons.
```

```{warning}
Do not use `email` to decide access, unless `email_verified` is `True`. Some providers let a user
type in an address that the user does not own. Then a check such as
`user.email.endswith("@example.com")` lets the wrong person in. Treat `None` the same as `False`.
```

A provider can send half of a character, for example half of an emoji in a name that it cut too
short. Such a text cannot be in a response, so fastgate changes it. In `name`, the half becomes the
replacement character `�`. An `email` with a half becomes `None`, because a changed address is
another address.

Some providers send `email_verified` as the text `"true"` or `"false"`. fastgate reads both forms.
If the email comes from the UserInfo endpoint, `email_verified` comes from there too.

## Sign In

Send the user to the sign-in route with a link:

```html
<a href="/auth/login">Sign in</a>
```

## Sign Out

The sign-out route accepts only `POST`, and the session cookie is `SameSite=Lax`. Thus a link or a
form on another site cannot sign the user out. A form on a
[different subdomain](#forms-on-a-different-subdomain) of your site can. The user can then sign in
again, and the form gives no access to the account.

Use a form:

```html
<form method="post" action="/auth/logout">
  <button>Sign out</button>
</form>
```

```{note}
Sign-out ends the session in your application. The user stays signed in at the provider.
```

## Change Where the User Goes

After sign-in and after sign-out, fastgate sends the user to `/`. To change this, give the paths to
`create_router`:

```python
router = create_router(provider, after_login="/dashboard", after_logout="/goodbye")
```

## Errors

If the sign-in fails, the callback route does not sign the user in. If the sign-in cannot start, the
sign-in route does not send the user to the provider. The two routes answer with a status and an
error code in JSON:

```json
{"detail": {"error": "access_denied", "error_description": "The user cancelled"}}
```

| Status | When |
| --- | --- |
| `400` | A security check failed, or the provider reported an error. Only the callback route answers with this status. |
| `502` | fastgate could not reach the provider, the provider sent an answer that is not usable, or fastgate refused the provider metadata. |

Here are some error codes that you can see from the callback route:

| Error code | Meaning |
| --- | --- |
| `access_denied` | The user cancelled the sign-in at the provider. |
| `mismatching_state` | The callback does not belong to a sign-in that this browser started. See the usual causes below. |
| `invalid_grant` | The provider did not accept the code. |
| `bad_signature` | The ID token was not signed by the provider. |
| `invalid_claim` | A claim is wrong, for example the issuer, the audience, or a claim that is not text. The description names the claim, unless the provider sent this error code. Then it is the text of the provider. |
| `expired_token` | The ID token is too old. |
| `missing_id_token` | The provider did not return an ID token. |
| `invalid_userinfo` | The UserInfo response is for a different user than the ID token. |

The usual causes of `mismatching_state` are:

- The sign-in started at a different host than the redirect URI, for example at `127.0.0.1` when the
  redirect URI is at `localhost`, or at `www.example.com` when it is at `example.com`. A browser
  sends a cookie only to the host that set it.
- The application uses plain HTTP with `https_only=True`, the default. A browser does not send a
  `Secure` cookie with plain HTTP.
- Only with the `SessionMiddleware` of Starlette: the sign-in values made the session cookie too
  large. A browser ignores a session cookie with more than 4,096 bytes in its name and value. With
  `add_session_middleware`, each sign-in has a
  [cookie of its own](configuration.md#sign-ins-in-progress).
- The processes or the servers of the application do not have the same `secret_key`, so the
  callback cannot read the values of a sign-in that a different one started. This occurs, for
  example, if the application makes a new key each time it starts and runs more than one worker.
  Give all of them [the same key](configuration.md#session-settings). After you change the key, a
  sign-in that was in progress can fail one time for the same reason.
- Two applications on one host have the same `cookie_name` and different keys, so each one gets the
  cookies of the other one. Give each application
  [its own `cookie_name`](configuration.md#cookie-names).
- The user needed more than 10 minutes at the provider.
- The browser opened the same callback URL again, for example with a reload.

If the browser sent no values of a sign-in in progress, the `error_description` says so and names the
first three causes. A browser deletes the values after 10 minutes, so a user who needed longer can
get this text too, and also a forged callback.

If the browser sent values that a different key signed, the `error_description` says so and speaks
about the `secret_key`. Only `add_session_middleware` can see this. The `SessionMiddleware` of
Starlette ignores a session cookie with a wrong signature, so you get the text for no values.

The two routes can answer with these error codes. The status is `502`:

| Error code | Meaning |
| --- | --- |
| `provider_unavailable` | A request to the provider failed. For example, the token endpoint answered with a 429 status, and named no OAuth error. |
| `invalid_provider_response` | The provider sent an answer that fastgate cannot use, for example a page that is not JSON, metadata with no token endpoint, or a value of the wrong type. |

If fastgate refuses the provider metadata, the two routes answer with these error codes. The status
is `502`, because the user did not cause the error. The callback route reads the metadata only in a
process that does not have it yet, for example after a restart. An error code in the callback URL
gives `400`, also if it is one of these:

| Error code | Meaning |
| --- | --- |
| `mismatching_issuer` | The issuer in the provider metadata is not the issuer in your configuration. |
| `insecure_endpoint` | The issuer uses HTTPS, but one of its endpoints does not. The description gives the endpoint. |
| `unsupported_token_auth_method` | The provider accepts no method that fastgate has to send the client secret. fastgate supports `client_secret_basic` and `client_secret_post`. |

## Logs

The user sees only the status and the error code. fastgate writes the cause of each failed sign-in
to the logger with the name `fastgate`:

| Level | When |
| --- | --- |
| `ERROR` | The status is `502`. The record has the traceback of the cause, for example a TLS error or a timeout. |
| `WARNING` | The callback route rejected a sign-in, for example with `bad_signature` or `invalid_client`. Or fastgate could not read the provider metadata again after 24 hours, and continues with the old metadata. Or a session cookie of `add_session_middleware` is [too large for the browser](configuration.md#your-own-session-values). |
| `INFO` | The user cancelled the sign-in at the provider (`access_denied`). |

The records do not hold the code, the `state`, a token, or the client secret.

To see the `INFO` records too, set the level of the logger:

```python
import logging

logging.getLogger("fastgate").setLevel(logging.INFO)
```
