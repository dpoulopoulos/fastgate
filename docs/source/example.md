# <i class="fa-solid fa-flask"></i> Example Application

The repository has a small application that you can run. It has a home page, a protected page, and
a sign-out button. You can find it in
[`examples/app.py`](https://github.com/dpoulopoulos/fastgate/blob/main/examples/app.py).

## Run the Example

1. Clone the repository and install the dependencies:

    ```console
    user:~$ git clone git@github.com:dpoulopoulos/fastgate.git
    user:~$ cd fastgate
    user:~$ uv sync
    ```

1. Register an application at your provider, with this callback URL. See the
   [Quick Start](quickstart.md#register-your-application-at-the-provider) for the details.

    ```text
    http://localhost:8000/auth/callback
    ```

1. Copy the environment template:

    ```console
    user:~$ cp examples/.env.example examples/.env
    ```

1. Open `examples/.env` and fill in the issuer, the client ID, the client secret, and the session
   secret.

1. Start the example:

    ```console
    user:~$ uv run --env-file examples/.env --with uvicorn uvicorn --app-dir examples app:app
    ```

1. Open <http://localhost:8000> in your browser.

## Try It

On the home page:

1. Select **Who am I?**. You are not signed in, so you see `{"detail": "Not signed in"}`.
1. Go back and select **Sign in**. Your provider asks you to sign in, and then you come back to the
   home page.
1. Select **Who am I?** again. Now you see your ID, your email, and your name.
1. Go back and select **Sign out**.

```{note}
The example sets `SESSION_HTTPS_ONLY=false`, because it runs on plain HTTP on your machine. Do not
use this setting in a deployed application.
```
