"""Regression tests for security-sensitive dependency floors."""

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class TestDependencyPolicy(unittest.TestCase):
    def test_jinja2_security_floor_is_consistent(self):
        """All install paths must exclude Jinja2 versions vulnerable to GHSA-cpwx-vrp4-4pq7."""
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        setup_py = (ROOT / "setup.py").read_text(encoding="utf-8")

        self.assertRegex(requirements, r"(?im)^jinja2>=3\.1\.6\s*$")
        self.assertRegex(setup_py, r'["\']jinja2>=3\.1\.6["\']')


if __name__ == "__main__":
    unittest.main()
