# <span class="fa fa-shield"></span> Security

This page tells you what fastgate does to keep the sign-in safe, and what it does not do.

## What fastgate Does for You

fastgate uses the Authorization Code flow of OpenID Connect. [Authlib](https://authlib.org/) does
the protocol checks.

At sign-in, fastgate:

- Makes a new `state` value, so that only the browser that started a sign-in can finish it.
- Makes a new `nonce` value, so that an ID token cannot be used a second time.
- Uses PKCE with `S256`, so that a stolen code is of no use.
- Keeps these values for 10 minutes only, in a signed cookie of their own for each sign-in. Thus the
  answer of the sign-in route does not save the session, and a late answer cannot undo a sign-out.
  This is always true with `add_session_middleware`. With another session middleware, it is true
  only if fastgate [can find it](configuration.md#sign-ins-in-progress).

At the callback, fastgate:

- Checks the `state`.
- Exchanges the code for tokens, with the PKCE verifier and the client secret.
- Validates the ID token: the signature, the issuer, the audience, the expiry time, the issue time,
  and the `nonce`.
- Rejects a response with no ID token. Only a validated ID token says who the user is. fastgate
  ignores a `userinfo` field in the token response.
- Deletes the sign-in values, when the provider returns a code. If the provider returns an error,
  the values stay in their cookie until they expire.

When fastgate loads the provider metadata, it:

- Checks that the issuer in the metadata is the issuer in your configuration.
- Refuses an endpoint over plain HTTP if the issuer uses HTTPS. This applies to the authorization
  endpoint, the token endpoint, the UserInfo endpoint, and the URL of the signing keys. Thus, with
  an HTTPS issuer, the client secret and the tokens do not go over a connection that is not
  encrypted.

fastgate also accepts an issuer that uses plain HTTP, for development. Then it does not require
HTTPS for the endpoints. If the host of the issuer is not `localhost`, `127.0.0.1`, or `::1`,
fastgate writes a warning to the logger `fastgate` when you make the `Provider`. A person on the
network can then read the client secret, replace the signing keys, and sign in as each user.

For the session, fastgate:

- Sets the flags `HttpOnly`, `Secure`, and `SameSite=Lax` on each cookie.
- Signs each cookie, so that a user cannot change it.
- With HTTPS, starts the name of each cookie with `__Host-`. Thus a page on a different subdomain
  cannot set the cookie, and cannot replace the session of a user. fastgate also ignores a cookie
  whose name only looks like this after Starlette removes white space from it.
- Ends each session at a fixed time after sign-in: after `max_age`, and at most after 8 hours. No
  later request moves this time.
- Signs out a user who makes no request for the `idle_timeout`, if you set one.
- Keeps the time of the last request in a signed cookie of its own, if you set an `idle_timeout`. Thus
  an answer to a signed-in user does not send the session again, and a late answer cannot undo a
  sign-out.
- Accepts a session only from a provider of the application, with the client ID of the
  application. After you change the provider or the client ID, the users who are signed in are
  signed out.
- Accepts sign-out only with `POST`. A sign-out also cancels the sign-ins in progress, so a callback
  URL from before it does not sign the user in.

## What You Must Know

The session lives in a signed cookie. This is simple, and it needs no database. It also has limits:

- **`SameSite=Lax` does not protect from a different subdomain.** A form on `evil.example.com` can
  send a `POST` to `app.example.com` with the session cookie, and can sign the user out. For each
  route that changes something and does not require a JSON body, add
  [a check of the request](usage.md#forms-on-a-different-subdomain).
- **A `GET` route must not change anything.** A browser sends the cookie when a user follows a link
  to your application, from each site.
- **The server cannot end one session.** A stolen cookie works until it expires. To sign out all the
  users immediately, change the secret key.
- **The cookie is signed, not encrypted.** The user can read it. For this reason, fastgate stores
  only the fields of `User`, and no tokens.
- **fastgate does not keep the tokens of the provider.** You cannot call other APIs for the user
  with fastgate.

```{warning}
Always use HTTPS for a deployed application and for its provider. Without HTTPS, an attacker on the
network can read the session cookie and the client secret.
```

## Report a Problem

If you find a security problem, send an email to dimitris.a.poulopoulos@gmail.com. Do not open a
public issue.
