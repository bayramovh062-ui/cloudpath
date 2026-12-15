"""Request-scoped UI language for user-facing backend strings.

The API sets the language per request (``?lang=en``); rules, the viewmodel,
the report builder and QR-Guard read it through :func:`pick`, which returns
the Azerbaijani or English variant of a string. Default is "az", so CLI use
and existing tests are unaffected.
"""
from __future__ import annotations

import contextvars

LANGS = ("az", "en")

_lang: contextvars.ContextVar[str] = contextvars.ContextVar("cp_lang", default="az")


def set_lang(lang: str | None) -> str:
    """Set the current language; unknown/missing values fall back to 'az'."""
    value = lang if lang in LANGS else "az"
    _lang.set(value)
    return value


def lang() -> str:
    return _lang.get()


def pick(az: str, en: str) -> str:
    """Return the string for the current language."""
    return en if _lang.get() == "en" else az
