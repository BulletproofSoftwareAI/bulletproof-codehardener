"""The SDK reports the release version from ONE source.

Run from sdks/python:  python3 -m unittest discover -s tests
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

import codehardener
from codehardener import CodeHardener
from codehardener._version import _from_pyproject

HERE = Path(__file__).resolve().parent
PYPROJECT = HERE.parent / "pyproject.toml"
REPO = HERE.parent.parent.parent


def pyproject_version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', PYPROJECT.read_text(encoding="utf-8"), re.M)
    assert m, "pyproject.toml has no [project] version"
    return m.group(1)


class VersionTest(unittest.TestCase):
    def test_dunder_version_is_the_pyproject_version(self) -> None:
        self.assertEqual(codehardener.__version__, pyproject_version())
        self.assertNotEqual(codehardener.__version__, "0.1.0")

    def test_user_agent_carries_the_same_version(self) -> None:
        client = CodeHardener("ch_test")
        try:
            self.assertEqual(
                client._client.headers["User-Agent"],
                f"codehardener-python/{pyproject_version()}",
            )
        finally:
            client._client.close()

    def test_matches_the_repo_release_version(self) -> None:
        backend = json.loads((REPO / "backend" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(codehardener.__version__, backend["version"])

    def test_a_foreign_pyproject_is_ignored(self) -> None:
        # Installed under site-packages, the neighbouring pyproject.toml (if any)
        # belongs to someone else and must not supply our version.
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "pyproject.toml"
            p.write_text('[project]\nname = "other"\nversion = "9.9.9"\n', encoding="utf-8")
            self.assertIsNone(_from_pyproject(p))
            p.write_text('[project]\nname = "codehardener"\nversion = "1.2.3"\n', encoding="utf-8")
            self.assertEqual(_from_pyproject(p), "1.2.3")
            self.assertIsNone(_from_pyproject(Path(d) / "missing.toml"))


if __name__ == "__main__":
    unittest.main()
