"""Tests for the documentation configuration."""

import runpy
from pathlib import Path

CONF = Path(__file__).parent.parent / "docs" / "source" / "conf.py"


def test_docs_load_no_remote_assets() -> None:
    """The documentation pages must not load scripts or styles from another host."""
    conf = runpy.run_path(str(CONF))
    assets = [*conf.get("html_js_files", []), *conf.get("html_css_files", [])]
    remote = [a for a in assets if "//" in (a if isinstance(a, str) else a[0])]
    assert remote == []
