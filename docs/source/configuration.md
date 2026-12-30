# <span class="fa fa-sliders"></span> Configuration

fastgate has two groups of settings: the provider settings and the session settings.

## Provider Settings

`ProviderConfig` holds the settings for one OIDC provider. For a second provider, see
[More Than One Provider](#more-than-one-provider). Each value can come from an environment
variable or from an argument.

| Environment variable | Argument | Required | Description |
| --- | --- | --- | --- |
| `FASTGATE_ISSUER` | `issuer` | Yes | The issuer URL of the provider, exactly as the provider publishes it. It must be an absolute URL that starts with `https://` or `http://`, with no white space, no query (`?`), no fragment (`#`), and no `{`, `}`, `<`, or `>` in it. A port, if there is one, must be a number from 1 to 65535. |
| `FASTGATE_CLIENT_ID` | `client_id` | Yes | The client ID that the provider gave to your application. It must have no line break and no other control character in it. |
| `FASTGATE_CLIENT_SECRET` | `client_secret` | Yes | The client secret that the provider gave to your application. It must have no line break and no other control character in it. |
| `FASTGATE_REDIRECT_URI` | `redirect_uri` | Yes | The callback URL of your application. It must be an absolute URL that starts with `https://` or `http://`, with no white space, no fragment (`#`), and no `{`, `}`, `<`, or `>` in it. A port, if there is one, must be a number from 1 to 65535. Register the same URL at the provider. |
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

Each item of `scopes` is one scope, with no white space in it. Write `("openid", "profile", "email")`,
and not `("openid", "profile email")`. fastgate refuses the second one when the application starts.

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

### Set the Timeout

By default, fastgate waits 5 seconds for the provider. Some providers need more time, for example
one that you run on your own server, after a restart. The `timeout` argument of `Provider` sets the
limit, in seconds. It must be more than zero:

```python
from fastgate import Provider, ProviderConfig

provider = Provider(ProviderConfig(), timeout=30)
```

`timeout` is an argument of `Provider` only. It has no environment variable.

The limit is for each step of one request to the provider, for example the connection or the wait
for data. It is not a limit for the full request, or for the full sign-in, which sends up to four
requests: for the metadata, the tokens, the signing keys, and the UserInfo. When a step takes too
long, the answer has the status 502.

If you give `Provider` your own `transport`, fastgate passes the limit to it with each request, and
the transport applies it.

### More Than One Provider

One application can use more than one provider. Make one `Provider` for each of them, and include
the router of each one with a different prefix.

The `FASTGATE_` environment variables hold the settings of one provider only. Thus give the
settings of each provider as arguments. You can read them from environment variables with your own
names:

```python
import os

from fastgate import Provider, ProviderConfig, create_router

google = Provider(
    ProviderConfig(
        issuer="https://accounts.google.com",
        client_id=os.environ["GOOGLE_CLIENT_ID"],
        client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        redirect_uri="https://app.example.com/auth/google/callback",
    )
)
microsoft = Provider(
    ProviderConfig(
        issuer="https://login.microsoftonline.com/my-tenant-id/v2.0",
        client_id=os.environ["MICROSOFT_CLIENT_ID"],
        client_secret=os.environ["MICROSOFT_CLIENT_SECRET"],
        redirect_uri="https://app.example.com/auth/microsoft/callback",
    )
)

app.include_router(create_router(google), prefix="/auth/google")
app.include_router(create_router(microsoft), prefix="/auth/microsoft")
```

Each provider has its own redirect URI, with the prefix of its router in it.

```{warning}
Give all four required settings to each `ProviderConfig`. A `FASTGATE_` environment variable fills
in an argument that you do not give, also for the second provider.
```

Some things to know:

- `User.issuer` tells you which provider signed the user in.
- The callback of one provider refuses a sign-in that started at the other one.
- `current_user` accepts a session only if its issuer and its client ID are those of a provider
  that has routes in the application. It searches the routes of the application for them, also in
  routers and in mounted sub-applications. It does not search a sub-application that has a
  [session of its own](#your-own-session-values).
- A sub-application can be mounted inside a middleware, for example `CORSMiddleware(api, ...)`. The
  search finds its routes if each middleware keeps the application that it wraps in `app`. A
  middleware that is a function does not do this, and the `/login` of the sub-application then writes
  an `ERROR` record to the logger `fastgate`. If the search finds only other clients, fastgate also
  refuses the sessions of this sub-application.
- An application that has no fastgate routes cannot do this check. This is the case for a second
  service that only reads the cookie of the first one. It accepts a session from each issuer and
  each client.
- Applications with fastgate routes that share a session on purpose must use the same client ID.

### Changes at the Provider

fastgate reads the metadata and the signing keys of the provider at the first sign-in, and keeps
them in memory. You do not restart the application when the provider changes them:

- After 24 hours, fastgate reads the two again at the next sign-in.
- If an ID token has an unknown key ID or a wrong signature, fastgate reads the signing keys again
  and checks the token one more time. It does this at most one time per minute. Other sign-ins that
  finish during this request wait for it, and also check their tokens with the new keys.
- If fastgate cannot read one of the signing keys, for example because of an unknown curve, it
  ignores this key and uses the other ones. It writes a warning with the key ID to the logger
  `fastgate`. If it cannot read any key, the answer has the status 502.
- If the provider does not answer, or its new metadata is not valid, fastgate continues with the old
  values. It writes a warning to the logger `fastgate`, and tries again after one minute.

A change to the URL of an endpoint can thus need 24 hours to reach fastgate. A restart reads the
new metadata immediately.

## Session Settings

`add_session_middleware` adds the cookie that keeps the user signed in.

```python
import os

from fastgate import add_session_middleware

add_session_middleware(app, secret_key=os.environ["SESSION_SECRET"])
```

| Argument | Default | Description |
| --- | --- | --- |
| `secret_key` | (required) | The key that signs the cookie. It must have 32 or more characters. Keep it secret. |
| `max_age` | `28800` (8 hours) | The lifetime of the session, in whole seconds, from the sign-in. No later request makes it longer. |
| `idle_timeout` | `None` (no idle timeout) | The longest time between two requests of a signed-in user, in whole seconds. After that time with no request, the user is signed out. |
| `https_only` | `True` | Set the `Secure` flag on the cookie. Turn this off only for local development on plain HTTP. It also sets the [names of the cookies](#cookie-names). |
| `cookie_name` | `"fastgate"` | The part of the [names of the cookies](#cookie-names) that is specific to your application. Set it when more than one application that uses fastgate runs on one host. |

`max_age` and `idle_timeout` are whole numbers of seconds (`int`), larger than zero. For another
value, `add_session_middleware` raises an error: a `TypeError` for a value that is not an `int`, for
example `900.0`, and a `ValueError` for zero or less. If you start from a `timedelta`, change the
result to an `int`:

```python
from datetime import timedelta

add_session_middleware(
    app,
    secret_key=os.environ["SESSION_SECRET"],
    idle_timeout=int(timedelta(minutes=15).total_seconds()),
)
```

Some things to know about the session:

- The cookie has the name `__Host-fastgate_session`. See [Cookie Names](#cookie-names).
- The cookie is `HttpOnly`, `Secure`, and `SameSite=Lax`.
- A session ends `max_age` seconds after the sign-in. fastgate saves this time in the session at
  sign-in. A request that sends the cookie again does not move it, for example a route of yours that
  writes to `request.session`.
- A session ends at most 8 hours after sign-in, also when `max_age` is longer.
- If you change `secret_key`, all the users are signed out.
- All the processes and all the servers of an application need the same `secret_key`. Do not make
  it in the code, for example with `secret_key=secrets.token_urlsafe(32)`, because each process
  then has its own key. Some sign-ins then fail, and a signed-in user can get a `401` answer.
- Each application and each environment, for example staging and production, needs its own
  `secret_key`. Do not copy the key with the other settings.
- Earlier versions of fastgate did not save the client ID in the session. When you update, all the
  users are signed out one time. A second service that only reads the cookie does not check the
  client ID, so it continues to accept the sessions.

### Cookie Names

The names of the cookies of fastgate depend on `cookie_name` and `https_only`. With the default
`cookie_name`, they are:

| Cookie | `https_only=True` (default) | `https_only=False` |
| --- | --- | --- |
| Session | `__Host-fastgate_session` | `fastgate_session` |
| Values of one sign-in in progress | `__Host-fastgate_sign_in_` and the `state` of the sign-in | `fastgate_sign_in_` and the `state` of the sign-in |
| Time of the last request, only with an `idle_timeout` | `__Host-fastgate_activity_` and the ID of the session | `fastgate_activity_` and the ID of the session |

A browser accepts a cookie with the [`__Host-`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes)
prefix only if it is `Secure`, has `Path=/`, and has no `Domain`. Thus a page on a different
subdomain cannot set it for your application, and cannot replace the session of a user. Without the
`Secure` flag, a browser refuses the prefix, so the names have none.

Starlette removes white space from the name of a cookie, also the bytes `0xA0` and `0x85`, which a
browser keeps. A different subdomain could use this to disguise its cookie as the session cookie.
Thus fastgate removes each cookie whose name starts or ends with such a byte from the request. Your
application does not get these cookies.

Earlier versions of fastgate used the names with no prefix also with HTTPS. When you update, all the
users are signed out one time. If something else reads or names the cookie, for example a second
service, a proxy, or a test, change it to the new name. A second service that uses fastgate must
update at the same time, with the same `https_only` value.

Give each application its own `cookie_name` when two or more applications that use fastgate run on
one host, for example on two ports of `localhost`, or under two paths of one domain. A browser
[does not separate the cookies of two ports](https://www.rfc-editor.org/rfc/rfc6265#section-8.5),
and the cookies of fastgate have `Path=/`. With the same name, each application thus replaces the
session of the other one, and the user is signed out. Applications on two different subdomains do
not need this.

```python
add_session_middleware(app, secret_key=os.environ["SESSION_SECRET"], cookie_name="reports")
```

The names then start with `__Host-reports_`, for example `__Host-reports_session`. The name can have
letters, digits, and the characters ``!#$%&'*+-.^_`|~``. For another character,
`add_session_middleware` raises a `ValueError`. A new name signs out all the users one time.
A second service that uses fastgate to read the cookie needs the same `cookie_name`, as it needs the
same `secret_key`.

### Sign-Ins in Progress

fastgate keeps the values of each sign-in in progress (the `state`, the `nonce`, and the PKCE
verifier) in a signed cookie of its own. Some things to know about these cookies:

- With `add_session_middleware`, the sign-in route does not save the session. Thus its answer, also a
  late one, cannot undo a sign-out or bring the session of an earlier user back.
- A user can start sign-ins in more than one tab, also at the same moment, and finish each of them.
- Each cookie lives for 10 minutes. The callback deletes the cookie of its sign-in, and a sign-out
  deletes all of them.
- A new sign-in keeps only the newest four of the others. Sign-ins that start at the same moment do
  not see each other, so a browser can have more than five for a short time.
- An application that adds the `SessionMiddleware` of Starlette with `app.add_middleware`, in place of
  `add_session_middleware`, also has these cookies, with the same protection from a late answer. They
  have the secret key and the attributes of its session cookie. Their names start with the name of
  that cookie, for example `session_sign_in_`.
- fastgate must find that `SessionMiddleware` in the application that has the fastgate routes. It does
  not find one that is around the application, for example `SessionMiddleware(app, ...)`, one of a
  mount or of an outer application, one inside a middleware that does not keep the application that
  it wraps in `app`, or a session middleware of a different package. There the values are in the
  session. A late answer of the sign-in route can then undo a sign-out, and sign-ins that run at the
  same moment can cancel each other. Use `add_session_middleware` to prevent this.
- Earlier versions of fastgate kept these values in the session cookie. A user who is at the provider
  while you update must start the sign-in again.

### Idle Timeout

An idle timeout signs out a user who makes no request for a set time. An active user stays signed
in until the end of the session. This example signs out a user after 15 minutes with no request:

```python
add_session_middleware(
    app,
    secret_key=os.environ["SESSION_SECRET"],
    idle_timeout=15 * 60,
)
```

Some things to know about the idle timeout:

- Each request of a signed-in user is activity, also a request to a route without `current_user`.
  A page that calls your application in the background thus keeps the user signed in.
- fastgate keeps the time of the last request in a cookie of its own. Its name is
  `__Host-fastgate_activity_` and the ID of the session (see [Cookie Names](#cookie-names)). It is signed, `HttpOnly`, `Secure`, and `SameSite=Lax`, and it holds
  only the ID and the time. Each answer to a signed-in user has a `Set-Cookie` header for it.
- Each answer with that header also has `Vary: Cookie`, also for a public page or a static file.
  Thus a shared cache does not give the cookie of one user to other visitors. An answer to a visitor
  with no session does not get the header, and a cache can still share it. A cache that ignores
  `Vary` is not safe here: set it to keep no answer that has a `Set-Cookie` header.
- The session cookie does not go back with each answer. Thus an answer that arrives late, for
  example from a slow report, cannot put an old session back after a sign-out.
- A session is live only with this cookie and the session cookie. Each sign-in makes a new ID, so the
  time of one session does not count for another one.
- The time of the last request is the time when its answer starts. A request that needs a long time
  before its answer is thus activity until then.
- An answer that your application streams, for example server-sent events or a large download, is
  not activity after its start. If your users watch a stream for longer than the idle timeout, let
  the page send a small request to your application from time to time, more often than the idle
  timeout.
- fastgate can save that time only with an answer. While a slow request runs, the other requests of
  the browser do not see it. With a timeout of 15 minutes, a user can start a slow report 10
  minutes after the last request, and open the next page 6 minutes later, before the report
  is ready. That page sees only the older time, so the user is signed out.
- An open WebSocket connection is not activity. A cookie goes only with an HTTP answer, so the
  session cannot save the time of a WebSocket message.
- Activity does not move the end of the session. The session still ends `max_age` seconds after the
  sign-in, and at most after 8 hours.
- An `idle_timeout` longer than `max_age` has no effect.
- When you set `idle_timeout` for the first time, the users who are signed in at that moment are
  signed out. Their sessions do not have an ID. The same occurs one time when you update from a
  version of fastgate that kept the time in the session cookie.

The secret key is the only protection of the session. A person who knows it can make a valid session
for each user. For this reason, `add_session_middleware` raises a `ValueError` if the key has fewer
than 32 characters. Make a key with this command:

```console
user:~$ python -c "import secrets; print(secrets.token_urlsafe(32))"
```

The key is a `str`. For another type, also `bytes` or a pydantic `SecretStr`,
`add_session_middleware` raises a `TypeError`. If your settings keep the key in a `SecretStr`, give
its value with `get_secret_value()`:

```python
class Settings(BaseSettings):
    session_secret: SecretStr


add_session_middleware(app, secret_key=Settings().session_secret.get_secret_value())
```

### Your Own Session Values

Starlette has only one session for each request. fastgate shares it with your application, so you
can keep your own values in `request.session`:

```python
@app.post("/cart")
async def add_to_cart(request: Request) -> None:
    request.session["cart"] = ["book"]
```

Some things to know about the shared session:

- Do not add a `SessionMiddleware` of your own. `add_session_middleware` raises a `RuntimeError` if
  the application already has one.
- fastgate keeps the user in the key `_fastgate_user`. With a session middleware that it
  [cannot find](#sign-ins-in-progress), it also keeps the sign-in values in keys that start with
  `_state_oidc_`. Do not use these keys.
- Sign-in and sign-out remove all your values from the session. Thus a value of a visitor does not
  pass to the user who signs in, and no value stays after sign-out.
- The end of the session of a user also removes all your values. The session ends after `max_age`,
  after the `idle_timeout`, and when you change the provider or the client ID. fastgate removes the
  values from `request.session` of each later request, before your route runs.
- The cookie loses these values later: at the first 401 that `current_user` gives to an HTTP
  request, at the next sign-in or sign-out, when a route writes to `request.session`, or when the
  cookie ends. Until then, a person at the same browser can read them in the cookie. Other requests
  do not send the cookie, because a late answer would delete the session of a user who signed in
  again in the meantime.
- The values of a visitor who did not sign in stay until the cookie ends.
- A route that writes to the session sends the full session cookie again, with the content from
  the start of the request. If such a route is slow, its answer can replace a change that another
  request made in the meantime, for example a sign-out. This is a limit of a session in a cookie.
  Do not write to the session in a slow route.
- The cookie is signed, not encrypted. Do not put secrets in your values.
- A browser ignores a cookie with more than 4,096 bytes in its name and value. The change to the
  session is then lost, and the browser reports no error. Keep your values small.
  `add_session_middleware` writes a `WARNING` to the logger `fastgate` for each answer with such a
  session cookie.
- The user is in the same cookie. A user with very long claims, for example a very long name, can
  make it too large alone. That visitor cannot sign in: the callback route sends them to the next
  page as usual, but they are not signed in. Sign-in removes your values first, so the values from
  before it do not count.
- With a session middleware that fastgate [cannot find](#sign-ins-in-progress), the sign-in values
  are in the session cookie too. A visitor whose values nearly fill the cookie, for example with a
  large cart, then cannot sign in: the callback route answers with `mismatching_state`. fastgate
  writes no warning about the size there.

A mounted sub-application can have its own `SessionMiddleware`, for example an admin panel, and a
request to it keeps the user signed in. Its cookie needs a name that fastgate does not use. The
default name of Starlette is fine. Inside the sub-application, `request.session` is its own
session. Thus it does not have your values, and `current_user` answers 401 there.

fastgate cannot find this case, so you must prevent it: a `SessionMiddleware` that you add after
the call to `add_session_middleware`.

A mounted sub-application can also have its own fastgate session, for example a customer portal
with a sign-in of its own. Call `add_session_middleware` for it, with its own `cookie_name` and
`secret_key`. The two sessions stay apart: a sign-in, a sign-out, and an `idle_timeout` of one
application do not change the other one. A request to the sub-application still counts as activity
in the main application.

The clients of a sub-application with its own `SessionMiddleware` do not count in the main
application. Thus a sign-in at the portal does not sign the user in to the main application, also if
a customer changes the names of the cookies and the two secret keys are the same by mistake. A
service without fastgate routes cannot do this check, so always use different keys. fastgate finds a
`SessionMiddleware` that the sub-application adds with `add_middleware`, and one around it, for
example `app.mount("/portal", SessionMiddleware(portal, ...))`.

Such a sub-application with fastgate routes does not use the `max_age` and the `idle_timeout` of the
main application. fastgate has no idle timeout there, and ends the session at the latest 8 hours
after the sign-in. If the sub-application needs a shorter time limit or an idle timeout, call
`add_session_middleware` for it.

The main application does not need fastgate for this. An application with the `SessionMiddleware` of
Starlette can mount an application that uses fastgate, and each of the two keeps its own session.
The two cookies need different names here too.

```{warning}
Do not put the secret key in your code. Read it from an environment variable or from a secret store.
```
