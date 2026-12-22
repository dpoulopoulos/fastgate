"""A small FastAPI application that signs users in with fastgate.

Run it from the root of the repository:

    uv run --env-file examples/.env --with uvicorn uvicorn --app-dir examples app:app

Then open http://localhost:8000.
"""

import os
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse

from fastgate import (
    Provider,
    ProviderConfig,
    User,
    add_session_middleware,
    create_router,
    current_user,
)

app = FastAPI(title="fastgate example")

# The session cookie keeps the user signed in. The secret key signs the cookie.
add_session_middleware(
    app,
    secret_key=os.environ["SESSION_SECRET"],
    # Browsers send a `Secure` cookie only over HTTPS. Set this variable to
    # `false` for local development on plain HTTP.
    https_only=os.environ.get("SESSION_HTTPS_ONLY", "true").lower() != "false",
)

# `ProviderConfig` reads the `FASTGATE_` environment variables.
provider = Provider(ProviderConfig())

# This adds `/auth/login`, `/auth/callback`, and `/auth/logout`.
app.include_router(create_router(provider), prefix="/auth")

HOME_PAGE = """\
<!doctype html>
<title>fastgate example</title>
<h1>fastgate example</h1>
<p><a href="/auth/login">Sign in</a></p>
<p><a href="/me">Who am I?</a> (this page needs a sign-in)</p>
<form method="post" action="/auth/logout">
  <button>Sign out</button>
</form>
"""


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    """Show the home page. Everybody can see it."""
    return HOME_PAGE


@app.get("/me")
async def me(user: Annotated[User, Depends(current_user)]) -> User:
    """Return the signed-in user. A visitor who is not signed in gets the status 401."""
    return user
