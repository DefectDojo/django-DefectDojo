import re

from django.test import SimpleTestCase

from unittests.dojo_test_case import get_unit_tests_path

TEMPLATES = get_unit_tests_path().parent / "dojo" / "templates"
EDITOR_CALL = re.compile(r"new EasyMDE\(\{(.*?)\}\);", re.DOTALL)
SHORTCUTS_OFF = "shortcuts: {togglePreview: null, toggleSideBySide: null, toggleFullScreen: null}"


class TestMarkdownEditorOptions(SimpleTestCase):

    """Every markdown editor in the templates offers the same set of features."""

    def test_preview_is_off_in_every_editor(self):
        checked = 0
        for path in sorted(TEMPLATES.rglob("*.html")):
            source = path.read_text(encoding="utf-8")
            calls = EDITOR_CALL.findall(source)
            with self.subTest(template=path.name):
                self.assertEqual(source.count("new EasyMDE"), len(calls))
                for options in calls:
                    self.assertIn(SHORTCUTS_OFF, options)
                    toolbar = re.search(r"toolbar: \[(.*?)\]", options, re.DOTALL)
                    self.assertIsNotNone(toolbar, "the default toolbar has preview buttons")
                    self.assertNotIn("preview", toolbar.group(1))
                    self.assertNotIn("side-by-side", toolbar.group(1))
                    self.assertNotIn("fullscreen", toolbar.group(1))
            checked += len(calls)
        self.assertGreater(checked, 0)
