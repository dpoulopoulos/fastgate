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

### Test with the Newest Dependencies

The CI installs the versions in `uv.lock`. An application that installs fastgate gets the newest
versions. Thus a second workflow, "Newest dependencies", runs the tests with the newest versions
each Monday. It does not run for a pull request.

To do the same on your machine, run these commands. The first one changes `uv.lock`, so do not
commit that change by accident:

```console
user:~$ uv sync --upgrade
user:~$ uv run pytest
```

## Build the Documentation

To build this documentation on your machine, run:

```console
user:~$ uv run sphinx-build -W docs/source docs/build/html
```

Then open `docs/build/html/index.html` in your browser.
