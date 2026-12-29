"""Configuration file for the Sphinx documentation builder.

For the full list of built-in configuration values, see the documentation:
https://www.sphinx-doc.org/en/master/usage/configuration.html
"""

from importlib.metadata import version as _installed_version

# -- Project information -----------------------------------------------------
# https://www.sphinx-doc.org/en/master/usage/configuration.html#project-information

project = "fastgate"
copyright = "2026, Dimitris Poulopoulos"  # noqa: A001
author = "Dimitris Poulopoulos"
release = _installed_version("fastgate")

# -- General configuration ---------------------------------------------------
# https://www.sphinx-doc.org/en/master/usage/configuration.html#general-configuration

extensions = ["sphinx.ext.githubpages", "myst_parser", "sphinx_copybutton"]

templates_path = ["_templates"]
source_suffix = [".rst", ".md"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]
copybutton_exclude = ".linenos, .gp, .go"
myst_heading_anchors = 3

# -- Options for HTML output -------------------------------------------------
# https://www.sphinx-doc.org/en/master/usage/configuration.html#options-for-html-output

html_theme = "furo"
html_title = "fastgate"
html_static_path = ["_static"]
html_logo = "_static/logo.svg"
html_favicon = "_static/logo.svg"

# The brand color is vermilion (#F2441D). Links use a darker shade on a light
# background and a lighter shade on a dark background, so the text stays easy to read.
html_theme_options = {
    "light_css_variables": {
        "color-brand-primary": "#C8340F",
        "color-brand-content": "#C8340F",
    },
    "dark_css_variables": {
        "color-brand-primary": "#FF6A45",
        "color-brand-content": "#FF6A45",
    },
}
