"""
Tests for ``scripts/docs_parser_dedupe.py``, which writes the deduplication block on the parser pages.

The script is Django-free, so these tests import it by path and do not need the application.
``unittests/test_parsers.py`` compares what it reads with the running configuration.
"""

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "docs_parser_dedupe.py"

_spec = importlib.util.spec_from_file_location("docs_parser_dedupe", SCRIPT_PATH)
docs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(docs)

LEGACY = ["title", "cwe", "line", "file path", "description"]

SETTINGS = """\
HASHCODE_FIELDS_PER_SCANNER = {"Foo Scan": ["title", "file_path"]}
DEDUPE_ALGO_HASH_CODE = "hash_code"
DEDUPLICATION_ALGORITHM_PER_PARSER = {"Foo Scan": DEDUPE_ALGO_HASH_CODE}
"""


def parser(scan_types, name="FooParser", module="", attributes="ID = 'Foo'"):
    return f"{module}\n\nclass {name}:\n    {attributes}\n\n    def get_scan_types(self):\n        return {scan_types}\n"


def bullets(block):
    return [line[2:] for line in block.splitlines() if line.startswith("- ")]


class TestRenderBlock(unittest.TestCase):
    def test_hash_code(self):
        block = docs.render_block(["Tenable Scan"], {"Tenable Scan": "hash_code"}, {"Tenable Scan": ["title", "file_path"]})
        self.assertIn("**Algorithm:** hash code\n", block)
        self.assertEqual(["title", "file path"], bullets(block))
        self.assertLess(block.index("**Algorithm:**"), block.index("- title"))
        self.assertNotIn("**Scan type:**", block)

    def test_scan_type_without_settings_is_legacy(self):
        block = docs.render_block(["Prowler Scan"], {"Prowler": "hash_code"}, {"Prowler": ["title"]})
        self.assertIn("**Algorithm:** legacy\n", block)
        self.assertEqual(LEGACY, bullets(block))

    def test_unique_id_only_says_the_hash_is_not_used(self):
        block = docs.render_block(["AuditJS Scan"], {"AuditJS Scan": "unique_id_from_tool"}, {})
        self.assertIn("**Algorithm:** unique ID from tool\n", block)
        self.assertIn("does not use it for matching", block)

    def test_unique_id_or_hash_code(self):
        block = docs.render_block(["Akto Scan"], {"Akto Scan": "unique_id_from_tool_or_hash_code"}, {})
        self.assertIn("**Algorithm:** unique ID from tool, or hash code\n", block)

    def test_scan_types_with_different_settings_are_labelled(self):
        block = docs.render_block(["A", "B", "C"], {"B": "hash_code"}, {"B": ["title"]})
        self.assertIn("**Scan type:** `A`, `C`\n", block)
        self.assertIn("**Scan type:** `B`\n", block)
        self.assertEqual([*LEGACY, "title"], bullets(block))


class TestUpdatePage(unittest.TestCase):
    heading = "### Default Deduplication Hashcode Fields"

    def setUp(self):
        self.block = docs.render_block(["A"], {}, {})
        self.newer = docs.render_block(["A"], {"A": "hash_code"}, {"A": ["title"]})

    def test_replaces_only_the_block(self):
        page = f"# T\n\nBefore.\n\n{self.heading}\n\n{self.block}\n\nWhy: a reason.\n\n### Next\nText.\n"
        self.assertEqual(page.replace(self.block, self.newer), docs.update_page(page, self.newer))

    def test_inserts_under_a_bare_heading(self):
        page = f"# T\n\n{self.heading}\n\nWhy: a reason.\n"
        self.assertEqual(f"# T\n\n{self.heading}\n\n{self.block}\n\nWhy: a reason.\n", docs.update_page(page, self.block))

    def test_appends_when_there_is_no_heading(self):
        self.assertEqual(f"# T\n\n{self.heading}\n\n{self.block}\n", docs.update_page("# T\n", self.block))

    def test_second_run_changes_nothing(self):
        for page in ("# T\n", f"# T\n{self.heading}\n### Next\n", f"# T\n{self.heading.lower()}\nWhy.\n"):
            with self.subTest(page=page):
                once = docs.update_page(page, self.block)
                self.assertEqual(once, docs.update_page(once, self.block))

    def test_two_sections_are_refused(self):
        with self.assertRaises(ValueError):
            docs.update_page(f"{self.heading}\n\n{self.heading.lower()}\n", self.block)

    def test_a_lost_marker_is_refused(self):
        page = f"{self.heading}\n\n{self.block}\n"
        for marker in (docs.START, docs.END):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                docs.update_page(page.replace(marker, ""), self.block)


class TestMain(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, path, text):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def make_root(self, parsers, pages=None):
        self.write("dojo/settings/settings.dist.py", SETTINGS)
        for name, source in parsers.items():
            self.write(f"dojo/tools/{name}/parser.py", source)
        return {name: self.write(f"{docs.PAGES}/{name}.md", text) for name, text in (pages or {}).items()}

    def run_main(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = docs.main(["--root", str(self.root), *args])
        return result, output.getvalue()

    def test_reads_constants(self):
        self.make_root({
            "a": parser("[SCAN_TYPE]", module="SCAN_TYPE = 'A Scan'"),
            "b": parser("[self.ID]"),
            "c": parser("[f'{self.ID} Scan']"),
            "d": parser("FooParser.SCAN_TYPE", attributes="SCAN_TYPE = ['D Scan']"),
            "e": parser("['E Scan']") + parser("['E Scan V2']", name="FooParserV2"),
        })
        self.assertEqual(({"Foo Scan": "hash_code"}, {"Foo Scan": ["title", "file_path"]}), docs.load_settings(self.root))
        self.assertEqual(
            {"a": ["A Scan"], "b": ["Foo"], "c": ["Foo Scan"], "d": ["D Scan"], "e": ["E Scan", "E Scan V2"]},
            docs.page_scan_types(self.root),
        )

    def test_checkmarx_osa_is_on_the_checkmarx_page(self):
        self.make_root({"checkmarx": parser("['Checkmarx Scan']"), "checkmarx_osa": parser("['Checkmarx OSA']")})
        self.assertEqual({"checkmarx": ["Checkmarx Scan", "Checkmarx OSA"]}, docs.page_scan_types(self.root))

    def test_unreadable_scan_types_name_the_file(self):
        for scan_types in ("[build_name()]", "[UNKNOWN]", "build_names()"):
            with self.subTest(scan_types=scan_types):
                self.make_root({"foo": parser(scan_types)})
                with self.assertRaisesRegex(ValueError, "foo/parser.py"):
                    docs.page_scan_types(self.root)

    def test_missing_scan_types_name_the_file(self):
        sources = {
            "no return": "class FooParser:\n    def get_scan_types(self):\n        pass\n",
            "inherited": "class FooParser(BaseParser):\n    pass\n",
            "string": parser("'Foo Scan'"),
        }
        for name, source in sources.items():
            with self.subTest(name):
                self.make_root({"foo": source})
                with self.assertRaisesRegex(ValueError, "foo/parser.py"):
                    docs.page_scan_types(self.root)

    def test_check_then_write(self):
        page = self.make_root({"foo": parser("['Foo Scan']")}, {"foo": "# Foo\n"})["foo"]
        result, output = self.run_main()
        self.assertEqual(1, result)
        self.assertIn("foo.md", output)
        self.assertIn("python3 scripts/docs_parser_dedupe.py --write", output)
        self.assertEqual("# Foo\n", page.read_text(encoding="utf-8"))
        self.assertEqual(0, self.run_main("--write")[0])
        self.assertEqual(["title", "file path"], bullets(page.read_text(encoding="utf-8")))
        self.assertEqual(0, self.run_main()[0])

    def test_two_sections_name_the_page(self):
        text = f"{TestUpdatePage.heading}\n\n{TestUpdatePage.heading}\n"
        page = self.make_root({"foo": parser("['Foo Scan']")}, {"foo": text})["foo"]
        for args in ((), ("--write",)):
            with self.subTest(args=args):
                result, output = self.run_main(*args)
                self.assertEqual(1, result)
                self.assertIn("foo.md", output)
                self.assertEqual(text, page.read_text(encoding="utf-8"))

    def test_a_parser_without_a_page_is_reported(self):
        self.make_root({"foo": parser("['Foo Scan']")})
        result, output = self.run_main("--write")
        self.assertEqual(1, result)
        self.assertIn("foo.md", output)


class TestParserPages(unittest.TestCase):
    def test_every_page_matches_the_settings(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = docs.main([])
        self.assertEqual(0, result, output.getvalue())


if __name__ == "__main__":
    unittest.main()
