"""The SDK version, from one source: pyproject.toml's ``[project] version``.

An installed package answers from its distribution metadata, which setuptools
builds from pyproject.toml. A source checkout (not installed) reads
pyproject.toml directly. ``__version__`` and the User-Agent used to be a
hardcoded "0.1.0" that no release updated.
"""

from __future__ import annotations

import re
from importlib import metadata
from pathlib import Path

_PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def _from_pyproject(path: Path = _PYPROJECT) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    section = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if not section:
        return None
    body = section.group(1)
    # Installed under site-packages, parent.parent is site-packages itself:
    # only trust a pyproject.toml that describes THIS distribution.
    if not re.search(r'^name\s*=\s*"codehardener"\s*$', body, re.M):
        return None
    m = re.search(r'^version\s*=\s*"([^"]+)"\s*$', body, re.M)
    return m.group(1) if m else None


def _resolve() -> str:
    # A source checkout wins over a stale installed copy of an older release.
    found = _from_pyproject()
    if found:
        return found
    try:
        return metadata.version("codehardener")
    except metadata.PackageNotFoundError:
        # Never invent a release number: say plainly that it is unknown.
        return "0+unknown"


__version__ = _resolve()
