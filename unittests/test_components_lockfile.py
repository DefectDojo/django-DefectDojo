"""
Floors for packages that ``components/yarn.lock`` resolves transitively.

``collectstatic`` copies ``components/node_modules`` into the static tree that the nginx image
serves, so every package the lockfile installs ships in that image and is read by the image's
CVE scan, whether or not a page loads it. A transitive copy is easy to miss: a direct bump
(Dependabot's usual change) leaves a stale nested range resolved where it was. These tests
read the lockfile and fail when any resolution of a listed package is below its floor.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from django.test import SimpleTestCase

COMPONENTS = Path(__file__).parents[1] / "components"
YARN_LOCK = COMPONENTS / "yarn.lock"
PACKAGE_JSON = COMPONENTS / "package.json"

# package -> lowest version allowed anywhere in the lockfile, and why.
MINIMUM_VERSIONS = {
    # parse5 7.0.0 up to 8.1.1 throws an uncaught RangeError on two consecutive low surrogates
    # (Preprocessor#_processSurrogate). It arrives through hast-util-raw and hast-util-from-html.
    "parse5": ("8.1.1", "denial of service via malformed surrogate input, fixed in 8.1.1"),
}

# The resolved version of an entry: `  version "1.2.3"` (yarn v1) or `  version: 1.2.3` (Berry).
_VERSION = re.compile(r'^\s+version:?\s+"?(?P<version>[^"\s]+)"?\s*$')
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")


def _split_spec(spec):
    """Split `name@range` at the `@` that ends the name (a scoped name starts with `@`)."""
    at = spec.find("@", 1)
    return (spec, "") if at == -1 else (spec[:at], spec[at + 1:])


def _package_names(header):
    """
    Return the real package names an entry header resolves.

    A header lists one or more specs, e.g. `parse5@^7.0.0:` or
    `"@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0":`. An npm alias (`html-parser@npm:parse5@^7.0.0`)
    installs `parse5`, so it is recorded under that name, not the alias. Berry writes a plain
    range as `parse5@npm:^7.0.0`, which keeps its own name.
    """
    names = set()
    for raw_spec in header.rstrip().rstrip(":").split(","):
        name, version_range = _split_spec(raw_spec.strip().strip('"'))
        if not version_range:
            # Not a package spec: Berry's `__metadata:` block.
            continue
        if version_range.startswith("npm:"):
            target, target_range = _split_spec(version_range[len("npm:"):])
            if target_range:
                name = target
        names.add(name)
    return names


def _resolved_versions(lockfile_text):
    """Return {package name: [resolved version strings]} for a yarn lockfile (v1 or Berry)."""
    resolved = {}
    current = set()
    for line in lockfile_text.splitlines():
        if line and not line.startswith((" ", "#")):
            current = _package_names(line) if line.rstrip().endswith(":") else set()
            continue
        match = _VERSION.match(line)
        if match and line.startswith("  ") and not line.startswith("   "):
            for name in current:
                resolved.setdefault(name, []).append(match.group("version"))
    return resolved


def _semver_key(version):
    """
    Order versions by semver precedence: a prerelease sorts below its release.

    `8.1.1-rc.0` is lower than `8.1.1`, so it does not meet an 8.1.1 floor. Build metadata is
    ignored, as semver says. An unparsable version raises, so the test cannot pass on it.
    """
    match = _SEMVER.match(version)
    if not match:
        msg = f"not a semver version: {version!r}"
        raise ValueError(msg)
    major, minor, patch, prerelease, _build = match.groups()
    return (int(major), int(minor), int(patch), 0 if prerelease else 1)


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

    def test_parser_records_an_npm_alias_under_the_real_package(self):
        sample = (
            "# yarn lockfile v1\n\n"
            '"html-parser@npm:parse5@^7.0.0":\n  version "7.3.0"\n\n'
            '"@x/alias@npm:@scope/pkg@^1.0.0":\n  version "1.0.0"\n'
        )
        self.assertEqual(
            {"parse5": ["7.3.0"], "@scope/pkg": ["1.0.0"]},
            _resolved_versions(sample),
        )

    def test_parser_reads_a_berry_lockfile(self):
        sample = (
            "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n"
            '"parse5@npm:^7.0.0":\n  version: 7.3.0\n  resolution: "parse5@npm:7.3.0"\n'
            '  dependencies:\n    entities: "npm:^6.0.0"\n\n'
            '"@scope/pkg@npm:^1.0.0, @scope/pkg@npm:^1.2.0":\n  version: 1.4.2\n'
        )
        self.assertEqual(
            {"parse5": ["7.3.0"], "@scope/pkg": ["1.4.2"]},
            _resolved_versions(sample),
        )

    def test_a_prerelease_is_below_its_release(self):
        self.assertLess(_semver_key("8.1.1-rc.0"), _semver_key("8.1.1"))
        self.assertGreater(_semver_key("8.1.2-rc.0"), _semver_key("8.1.1"))
        self.assertEqual(_semver_key("8.1.1+build.5"), _semver_key("8.1.1"))
        with self.assertRaises(ValueError):
            _semver_key("latest")

    def test_lockfile_resolves_every_direct_dependency(self):
        # Guards the floor test against passing on an empty parse: if the lockfile's format
        # changes so this parser reads nothing, the direct dependencies go missing and this fails.
        resolved = _resolved_versions(YARN_LOCK.read_text())
        direct = json.loads(PACKAGE_JSON.read_text())["dependencies"]
        self.assertTrue(direct)
        missing = sorted(name for name in direct if name not in resolved)
        self.assertEqual([], missing, "components/yarn.lock has no resolution for these direct dependencies")

    def test_no_resolution_below_its_floor(self):
        resolved = _resolved_versions(YARN_LOCK.read_text())
        for package, (floor, reason) in MINIMUM_VERSIONS.items():
            for version in resolved.get(package, []):
                with self.subTest(package=package, version=version):
                    self.assertGreaterEqual(
                        _semver_key(version),
                        _semver_key(floor),
                        f"components/yarn.lock resolves {package} {version}, below {floor} "
                        f"({reason}). Re-resolve the entry that depends on the old range so it "
                        "picks up a release that needs the fixed one.",
                    )
