# <span class="fa fa-google"></span> Sign In with Google

This page shows you how to register your application at Google, and how to give the values of
Google to fastgate. At the end, a user can sign in to your application with a Google account.

It gives the Google steps for the first section of the [Quick Start](quickstart.md). The other
sections of the Quick Start are the same for each provider.

You need:

- A Google account.
- Access to the [Google Cloud console](https://console.cloud.google.com/).

```{note}
Google changes the names in its console from time to time. If a name on this page is not the name
that you see, look for the nearest one, or read the
[Google guide for OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).
```

## Create a Project

A Google Cloud project holds the settings of your application.

1. Open the [Google Cloud console](https://console.cloud.google.com/).

1. Open the list of projects at the top of the page, and select **New project**.

1. Give the project a name, and select **Create**.

1. Make sure that the new project is the one that the console shows at the top of the page.

If you have a project for your application already, use it.

## Configure the Consent Screen

The consent screen is the page that Google shows to the user at sign-in. It tells the user which
application asks for access.

1. Open the menu, and select **Google Auth Platform**. In some accounts, this is **APIs & Services**
   and then **OAuth consent screen**.

1. Select **Get started**.

1. Give the name of your application and a support email address. The user sees the two on the
   consent screen.

1. Select the audience:

    | Audience | Who can sign in |
    | --- | --- |
    | **Internal** | Only the users of your Google Workspace organization. You see this option only if your project is in an organization. |
    | **External** | Each person with a Google account. |

1. Give a contact email address, accept the policy, and select **Create**.

An application with the audience **External** starts in the status **Testing**. In this status,
only the test users can sign in:

1. Open **Audience**.

1. Below **Test users**, select **Add users**, and give the email address of each person who must
   sign in.

When your application is ready for all users, select **Publish app** on the same page.

```{note}
fastgate asks for the scopes `openid`, `profile`, and `email`. Google does not require a
verification of your application for these scopes.
```

## Create the Client

The client is the record of your application at Google. It gives you the client ID and the client
secret.

1. Open **Clients**. In some accounts, this is **APIs & Services** and then **Credentials**.

1. Select **Create client**. In some accounts, this is **Create credentials** and then
   **OAuth client ID**.

1. For the application type, select **Web application**.

1. Give the client a name. Only you see this name.

1. Below **Authorized redirect URIs**, select **Add URI**, and give the callback URL of your
   application. For local development, use:

    ```text
    http://localhost:8000/auth/callback
    ```

1. Select **Create**.

1. Copy the **client ID** and the **client secret**, and keep them in a safe place.

```{warning}
Google shows the full client secret only at this moment. If you lose it, add a new secret to the
client, and remove the old one.
```

Some things to know about the redirect URI:

- It must be exactly the value of `FASTGATE_REDIRECT_URI`: the same scheme, host, port, and path,
  with no `/` at the end. If it is not, Google shows the error `redirect_uri_mismatch`.
- Google accepts `http://` only for `localhost` and for local IP addresses, such as `127.0.0.1`. All
  other hosts need `https://`.
- A change at Google can need some minutes before it has an effect.
- You do not need a value below **Authorized JavaScript origins**. fastgate does the sign-in on the
  server.

## Give the Values to fastgate

Put the values in the `.env` file of your application:

```bash
FASTGATE_ISSUER=https://accounts.google.com
FASTGATE_CLIENT_ID=<your-client-id>
FASTGATE_CLIENT_SECRET=<your-client-secret>
FASTGATE_REDIRECT_URI=http://localhost:8000/auth/callback
SESSION_SECRET=<a-long-random-text>
```

The client ID ends with `.apps.googleusercontent.com`. Copy all of it.

The issuer URL of Google is always `https://accounts.google.com`, with no `/` at the end.

Then continue with the Quick Start, from [Install fastgate](quickstart.md#install-fastgate).

## When You Deploy

Your application gets a new address when you deploy it, and Google must know it:

1. Open the client in the Google Cloud console.

1. Add the new callback URL below **Authorized redirect URIs**, for example
   `https://app.example.com/auth/callback`.

1. Set `FASTGATE_REDIRECT_URI` to the same URL in the environment of the deployed application.

1. If the audience is **External**, publish the application, or add each user as a test user.

Use a different client for each environment, for example one for development and one for
production. Then a secret that leaks from one environment does not open the other one. Set
`FASTGATE_CLIENT_ID` and `FASTGATE_CLIENT_SECRET` to the values of the client of that environment.

## Things to Know About Google

- `User.id` is the Google account ID of the user. It does not change when the user changes the
  email address, so use it to identify the user in your database.
- `User.email_verified` is `True` for almost all Google accounts. Check it before you use
  `User.email` to decide access. See [Usage](usage.md#the-user).
- Sign-out ends the session in your application only. The user stays signed in at Google, so the
  next sign-in can pass with no question from Google.
- The audience **External** lets each person with a Google account sign in. fastgate proves who the
  user is. Your application decides what the user can do.

## Problems

| What you see | Cause | What to do |
| --- | --- | --- |
| `Error 400: redirect_uri_mismatch` at Google | The redirect URI at Google is not the value of `FASTGATE_REDIRECT_URI`. | Make the two values the same, character for character. |
| `Error 403: access_denied` at Google | The application is in the status **Testing**, and the user is not a test user. | Add the user as a test user, or publish the application. |
| `Error 401: invalid_client` at Google | The client ID is wrong, or the client was deleted. | Copy the client ID again from the console. |
| `invalid_client` from fastgate | The client secret is wrong. | Add a new secret to the client, and set `FASTGATE_CLIENT_SECRET` to it. |
| `mismatching_state` from fastgate | The sign-in started at `127.0.0.1`, but the redirect URI is at `localhost`. | Open your application at `http://localhost:8000`. |
| `mismatching_issuer` from fastgate | `FASTGATE_ISSUER` is not exactly `https://accounts.google.com`. | Remove a `/` at the end, and check the spelling. |

See [Usage](usage.md#errors) for all the error codes of fastgate.
