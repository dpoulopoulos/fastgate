# <span class="fa fa-code"></span> Development

This page shows you how to work on fastgate itself.

fastgate uses [uv](https://docs.astral.sh/uv/) and supports Python 3.11 and newer.

## Set Up

1. Clone the repository:

    ```console
    user:~$ git clone git@github.com:dpoulopoulos/fastgate.git
    ```

1. Change to the repository directory:

    ```console
    user:~$ cd fastgate
    ```

1. Install the dependencies:

    ```console
    user:~$ uv sync
    ```

## Run the Checks

The CI runs these four commands. Run them before you open a pull request:

```console
user:~$ uv run ruff check
user:~$ uv run ruff format --check
user:~$ uv run mypy src
user:~$ uv run pytest
```

```{note}
The tests need no network and no real provider. They use a fake OIDC provider that runs in the same
process. One test file starts an HTTP server on `127.0.0.1`, to test the default HTTP client.
```

## Build the Documentation

To build this documentation on your machine, run:

```console
user:~$ uv run sphinx-build -W docs/source docs/build/html
```

Then open `docs/build/html/index.html` in your browser.
