# <span class="fa fa-rocket"></span> Quick Start

This page shows you how to add sign-in to a FastAPI application. At the end, a user can sign in
with a real provider, see a protected page, and sign out.

You need:

- Python 3.11 or newer.
- An account at an OIDC provider, for example Google, Microsoft Entra ID, or Keycloak.

## Register Your Application at the Provider

Each provider must know your application before it signs users in for you.

1. Open the console of your provider and create a new application. Providers name this in different
   ways: "OAuth client", "App registration", or "Client". Select the type "Web application".

1. Register the callback URL of your application. For local development, use:

    ```text
    http://localhost:8000/auth/callback
    ```

1. Write down the three values that the provider gives you:

    - The **issuer URL**, for example `https://accounts.google.com`.
    - The **client ID**.
    - The **client secret**.

```{note}
The issuer URL must be exactly the URL that the provider publishes. fastgate compares it with the
provider's metadata, and it stops if the two are not the same.
```

Here are the issuer URLs of some common providers:

| Provider | Issuer URL |
| --- | --- |
| Google | `https://accounts.google.com` |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| Keycloak | `https://<your-keycloak>/realms/<realm>` |

```{tip}
For Google, [Sign In with Google](google.md) shows each step in the Google Cloud console.
```

## Install fastgate

fastgate is on [PyPI](https://pypi.org/project/fastgate/). Make a project, then install fastgate,
together with a server to run your application:

```console
user:~$ uv init my-app
user:~$ cd my-app
user:~$ uv add fastgate uvicorn
```

```{tip}
If you use pip and not uv, run `pip install fastgate uvicorn` in your virtual environment.
```

## Configure fastgate

fastgate reads the provider settings from environment variables.

1. Create a file with the name `.env`:

    ```bash
    FASTGATE_ISSUER=https://accounts.google.com
    FASTGATE_CLIENT_ID=<your-client-id>
    FASTGATE_CLIENT_SECRET=<your-client-secret>
    FASTGATE_REDIRECT_URI=http://localhost:8000/auth/callback
    SESSION_SECRET=<a-long-random-text>
    ```

1. Make a value for `SESSION_SECRET`. fastgate refuses a key with fewer than 32 characters:

    ```console
    user:~$ python -c "import secrets; print(secrets.token_urlsafe(32))"
    ```

```{warning}
Do not commit the `.env` file. It holds secrets.
```

See [Configuration](configuration.md) for all the settings.

## Add fastgate to Your Application

Create a file with the name `main.py`:

```python
import os
from typing import Annotated

from fastapi import Depends, FastAPI

from fastgate import (
    Provider,
    ProviderConfig,
    User,
    add_session_middleware,
    create_router,
    current_user,
)

app = FastAPI()

# 1. Add the session cookie that keeps the user signed in.
add_session_middleware(
    app,
    secret_key=os.environ["SESSION_SECRET"],
    https_only=False,  # Only for local development on plain HTTP.
)

# 2. Connect to your provider. The settings come from the environment.
provider = Provider(ProviderConfig())

# 3. Add the sign-in, callback, and sign-out routes.
app.include_router(create_router(provider), prefix="/auth")


# 4. Protect a route.
@app.get("/me")
async def me(user: Annotated[User, Depends(current_user)]) -> User:
    return user
```

```{warning}
Remove `https_only=False` when you deploy your application. With HTTPS, the session cookie must have
the `Secure` flag, and that is the default.
```

## Sign In

1. Start your application:

    ```console
    user:~$ uv run --env-file .env uvicorn main:app
    ```

    ```{warning}
    Use `localhost` in your browser, not the `http://127.0.0.1:8000` that `uvicorn` prints. The
    redirect URI is at `localhost`, so a sign-in that starts at `127.0.0.1` fails with
    `mismatching_state`.
    ```

1. Open <http://localhost:8000/me> in your browser. You are not signed in, so the answer is:

    ```json
    {"detail": "Not signed in"}
    ```

1. Open <http://localhost:8000/auth/login>. Your provider asks you to sign in. After that, you come
   back to your application.

    ```{note}
    After sign-in, fastgate sends you to `/`. This small application has no page there, so you see
    "Not Found". This is correct. See [Usage](usage.md#change-where-the-user-goes) to change the
    target.
    ```

1. Open <http://localhost:8000/me> again. Now the answer is your user:

    ```json
    {
      "id": "1234567890",
      "issuer": "https://accounts.google.com",
      "email": "ada@example.com",
      "name": "Ada Lovelace",
      "email_verified": true
    }
    ```

That is all. Your application knows who the user is. 🎉

Next, read [Usage](usage.md) to learn how to protect routes and how to sign users out.
