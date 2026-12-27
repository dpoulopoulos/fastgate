# <span class="fa fa-sliders"></span> Configuration

fastgate has two groups of settings: the provider settings and the session settings.

## Provider Settings

`ProviderConfig` holds the settings for one OIDC provider. Each value can come from an environment
variable or from an argument.

| Environment variable | Argument | Required | Description |
| --- | --- | --- | --- |
| `FASTGATE_ISSUER` | `issuer` | Yes | The issuer URL of the provider, exactly as the provider publishes it. |
| `FASTGATE_CLIENT_ID` | `client_id` | Yes | The client ID that the provider gave to your application. |
| `FASTGATE_CLIENT_SECRET` | `client_secret` | Yes | The client secret that the provider gave to your application. |
| `FASTGATE_REDIRECT_URI` | `redirect_uri` | Yes | The callback URL of your application. Register the same URL at the provider. |
| `FASTGATE_SCOPES` | `scopes` | No | The scopes to request. The default is `openid`, `profile`, and `email`. |

### Read the Settings from the Environment

With no arguments, `ProviderConfig` reads the environment variables:

```python
from fastgate import ProviderConfig

config = ProviderConfig()
```

```{note}
Some type checkers report missing arguments for `ProviderConfig()`, because they do not know that
the values come from the environment. For mypy, enable the
[pydantic plugin](https://docs.pydantic.dev/latest/integrations/mypy/) to remove this error.
```

### Give the Settings in Code

An argument wins over an environment variable:

```python
from fastgate import ProviderConfig

config = ProviderConfig(
    issuer="https://accounts.google.com",
    client_id="my-client-id",
    client_secret="my-client-secret",
    redirect_uri="https://app.example.com/auth/callback",
)
```

### Change the Scopes

The scopes tell the provider which data about the user you want. They must include `openid`.

In the environment, `FASTGATE_SCOPES` is a JSON list:

```bash
FASTGATE_SCOPES='["openid", "email"]'
```

In code, it is a tuple:

```python
config = ProviderConfig(scopes=("openid", "email"))
```

```{note}
`ProviderConfig` cannot change after you create it, and it does not show the client secret when you
print it.
```

## Session Settings

`add_session_middleware` adds the cookie that keeps the user signed in.

```python
from fastgate import add_session_middleware

add_session_middleware(app, secret_key="a-long-random-text")
```

| Argument | Default | Description |
| --- | --- | --- |
| `secret_key` | (required) | The key that signs the cookie. Keep it secret. |
| `max_age` | `28800` (8 hours) | The lifetime of the cookie, in seconds, from the sign-in. Later requests do not make it longer. |
| `https_only` | `True` | Set the `Secure` flag on the cookie. Turn this off only for local development on plain HTTP. |

Some things to know about the session:

- The cookie has the name `fastgate_session`.
- The cookie is `HttpOnly`, `Secure`, and `SameSite=Lax`.
- A session ends at most 8 hours after sign-in, also when `max_age` is longer.
- If you change `secret_key`, all the users are signed out.

```{warning}
Do not put the secret key in your code. Read it from an environment variable or from a secret store.
```
