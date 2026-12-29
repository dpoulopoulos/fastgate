<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/dpoulopoulos/fastgate/main/docs/source/_static/logo-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/dpoulopoulos/fastgate/main/docs/source/_static/logo-wordmark-light.svg" alt="fastgate" width="280">
  </picture>
</p>

<p align="center">
  <a href="https://pypi.org/project/fastgate/"><img src="https://img.shields.io/pypi/v/fastgate" alt="PyPI version"></a>
  <a href="https://pypi.org/project/fastgate/"><img src="https://img.shields.io/pypi/pyversions/fastgate" alt="Python versions"></a>
  <a href="LICENSE"><img src="https://img.shields.io/pypi/l/fastgate" alt="License"></a>
</p>

User authentication for FastAPI backends, built on OpenID Connect (OIDC).

fastgate aims to give Python what [better-auth](https://www.better-auth.com/)
gives JavaScript: a small library that adds sign-in to your app without a
separate auth service.

> [!WARNING]
> fastgate is in early development. The API can change between releases.

## Features

- Sign in with any OIDC provider (Google, Microsoft, Keycloak, and others).
- Plug into FastAPI with a few lines of code.
- Safe defaults: PKCE, ID token validation, and a signed, `HttpOnly`,
  `Secure` session cookie.
- Full type hints.

## Installation

fastgate is on [PyPI](https://pypi.org/project/fastgate/). It needs Python 3.11
or newer.

With [uv](https://docs.astral.sh/uv/):

```bash
uv add fastgate
```

With pip:

```bash
pip install fastgate
```

## Quick start

You need Python 3.11 or newer, and an application registered at an OIDC
provider with the callback URL `http://localhost:8000/auth/callback`.

1. Make a project, then install fastgate and a server:

   ```bash
   uv init my-app
   cd my-app
   uv add fastgate uvicorn
   ```

2. Put your settings in a file with the name `.env`:

   ```bash
   FASTGATE_ISSUER=https://accounts.google.com
   FASTGATE_CLIENT_ID=<your-client-id>
   FASTGATE_CLIENT_SECRET=<your-client-secret>
   FASTGATE_REDIRECT_URI=http://localhost:8000/auth/callback
   SESSION_SECRET=<a-long-random-text>
   ```

   `SESSION_SECRET` must have 32 or more characters. Make a value with this command:

   ```console
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

3. Add fastgate to your application, in a file with the name `main.py`:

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

   # Add the session cookie that keeps the user signed in.
   add_session_middleware(
       app,
       secret_key=os.environ["SESSION_SECRET"],
       https_only=False,  # Only for local development on plain HTTP.
   )

   # Connect to your provider. The settings come from the environment.
   provider = Provider(ProviderConfig())

   # Add the sign-in, callback, and sign-out routes.
   app.include_router(create_router(provider), prefix="/auth")


   # Protect a route.
   @app.get("/me")
   async def me(user: Annotated[User, Depends(current_user)]) -> User:
       return user
   ```

4. Start your application:

   ```bash
   uv run --env-file .env uvicorn main:app
   ```

5. Open <http://localhost:8000/auth/login> to sign in. Then open
   <http://localhost:8000/me> to see your user.

The [documentation](https://dpoulopoulos.github.io/fastgate/) has the full
[quick start](https://dpoulopoulos.github.io/fastgate/quickstart.html), all the
settings, and the security notes.

## Example

[`examples/app.py`](examples/app.py) is a small application that you can run.
It has a home page, a protected page, and a sign-out button.

```bash
cp examples/.env.example examples/.env  # Then fill in the values.
uv run --env-file examples/.env --with uvicorn uvicorn --app-dir examples app:app
```

## Development

fastgate uses [uv](https://docs.astral.sh/uv/) and supports Python 3.11 and
newer.

```bash
git clone git@github.com:dpoulopoulos/fastgate.git
cd fastgate
uv sync
```

Run the checks:

```bash
uv run ruff check
uv run ruff format --check
uv run mypy src
uv run pytest
```

Build the documentation:

```bash
uv run sphinx-build -W docs/source docs/build/html
```

## License

fastgate has the [Apache License 2.0](LICENSE).
