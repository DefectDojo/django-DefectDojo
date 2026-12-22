"""
Floors for packages that ``components/yarn.lock`` resolves transitively.

``collectstatic`` copies ``components/node_modules`` into the static tree that the nginx image
serves, so every package the lockfile installs ships in that image and is read by the image's
CVE scan, whether or not a page loads it. A transitive copy is easy to miss: a direct bump
(Dependabot's usual change) leaves a stale nested range resolved where it was. These tests
read the lockfile and fail when any resolution of a listed package is below its floor.
"""
from __future__ import annotations

import re
from pathlib import Path

from django.test import SimpleTestCase

YARN_LOCK = Path(__file__).parents[1] / "components" / "yarn.lock"

# package -> lowest version allowed anywhere in the lockfile, and why.
MINIMUM_VERSIONS = {
    # parse5 7.0.0 up to 8.1.1 throws an uncaught RangeError on two consecutive low surrogates
    # (Preprocessor#_processSurrogate). It arrives through hast-util-raw and hast-util-from-html.
    "parse5": ((8, 1, 1), "denial of service via malformed surrogate input, fixed in 8.1.1"),
}

# A yarn v1 entry header, e.g. `parse5@^7.0.0:` or `"@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0":`.
_HEADER = re.compile(r'^"?(?P<name>@?[^@"\s]+)@')
_VERSION = re.compile(r'^\s+version "(?P<version>[^"]+)"$')


def _resolved_versions(lockfile_text):
    """Return {package name: [resolved version strings]} for a yarn v1 lockfile."""
    resolved = {}
    current = None
    for line in lockfile_text.splitlines():
        if line and not line.startswith((" ", "#")):
            match = _HEADER.match(line)
            current = match.group("name") if match else None
            continue
        match = _VERSION.match(line)
        if current and match:
            resolved.setdefault(current, []).append(match.group("version"))
    return resolved


def _version_tuple(version):
    return tuple(int(part) for part in re.match(r"(\d+)\.(\d+)\.(\d+)", version).groups())


class TestComponentsLockfileFloors(SimpleTestCase):

    def test_parser_reads_scoped_and_multi_range_headers(self):
        sample = (
            "# yarn lockfile v1\n\n"
            '"@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0":\n  version "1.4.2"\n\n'
            'parse5@^7.0.0:\n  version "7.3.0"\n  dependencies:\n    entities "^6.0.0"\n\n'
            'parse5@^8.0.0, parse5@^8.1.0:\n  version "8.1.1"\n'
        )
        self.assertEqual(
            {"@scope/pkg": ["1.4.2"], "parse5": ["7.3.0", "8.1.1"]},
            _resolved_versions(sample),
        )

    def test_no_resolution_below_its_floor(self):
        resolved = _resolved_versions(YARN_LOCK.read_text())
        for package, (floor, reason) in MINIMUM_VERSIONS.items():
            for version in resolved.get(package, []):
                with self.subTest(package=package, version=version):
                    self.assertGreaterEqual(
                        _version_tuple(version),
                        floor,
                        f"components/yarn.lock resolves {package} {version}, below "
                        f"{'.'.join(map(str, floor))} ({reason}). Re-resolve the entry that "
                        "depends on the old range so it picks up a release that needs the fixed one.",
                    )
