# <i class="fa-solid fa-book-open"></i> Usage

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

## The User

A `User` has three fields:

| Field | Type | Description |
| --- | --- | --- |
| `id` | `str` | The subject (`sub`) of the ID token. It is unique for one provider. |
| `email` | `str` or `None` | The email address, if the provider sent it. |
| `name` | `str` or `None` | The full name, if the provider sent it. |

```{note}
Use `id` to recognize a user in your database. An email address or a name can change.
```

## Sign In

Send the user to the sign-in route with a link:

```html
<a href="/auth/login">Sign in</a>
```

## Sign Out

The sign-out route accepts only `POST`. Thus a link on another site cannot sign the user out. Use a
form:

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

If the sign-in fails, the callback route does not sign the user in. It answers with a status and an
error code in JSON:

```json
{"detail": {"error": "access_denied", "error_description": "The user cancelled"}}
```

| Status | When |
| --- | --- |
| `400` | A security check failed, or the provider reported an error. |
| `502` | fastgate could not reach the provider. |

Here are some error codes that you can see:

| Error code | Meaning |
| --- | --- |
| `access_denied` | The user cancelled the sign-in at the provider. |
| `mismatching_state` | The callback does not belong to a sign-in that this browser started. |
| `invalid_grant` | The provider did not accept the code. |
| `bad_signature` | The ID token was not signed by the provider. |
| `invalid_claim` | A value in the ID token is wrong, for example the issuer or the audience. |
| `expired_token` | The ID token is too old. |
| `missing_id_token` | The provider did not return an ID token. |
| `provider_unavailable` | A request to the provider failed. |
