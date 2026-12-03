"""Starts the web dashboard with the chosen appearance.

Both a light and a dark theme are set up in BRAND_COLOR; each person can
switch in the ⋮ menu and their browser remembers it. THEME sets the start.
"""
import os
import sys

from . import config


def args():
    here = os.path.dirname(os.path.abspath(__file__))
    a = ["streamlit", "run", os.path.join(here, "dashboard.py"),
         "--theme.light.primaryColor", config.BRAND_COLOR,
         "--theme.dark.primaryColor", config.BRAND_COLOR]
    if config.THEME in ("light", "dark"):
        a += ["--theme.base", config.THEME]
    return a


def main():
    sys.stdout.flush()
    a = args()
    os.execvp(a[0], a)


if __name__ == "__main__":
    main()
