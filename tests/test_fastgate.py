"""Tests for the fastgate package."""

import fastgate


def test_hello_returns_greeting() -> None:
    """The package imports and `hello` returns the greeting."""
    assert fastgate.hello() == "Hello from fastgate!"
