"""
The current page in the pagination bar must stay readable.

tailwind.css styles `.pagination > li.active > a` (teal background, white text) inside `@layer components`.
dojo.css is unlayered, and unlayered rules outrank every cascade layer regardless of specificity, so its global
`a { color: var(--color-dd-interactive-700) }` replaced the white text with the background color: the current
page's number was invisible on every paginated table. dojo.css therefore needs its own (unlayered) rule for it.
"""

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

DOJO_CSS = Path(settings.DOJO_ROOT) / "static" / "dojo" / "css" / "dojo.css"


def dojo_css_without_comments():
    return re.sub(r"/\*.*?\*/", "", DOJO_CSS.read_text(encoding="utf-8"), flags=re.DOTALL)


def declarations_for(css, selector):
    """Return the declarations of every top-level rule whose selector list contains `selector`."""
    wanted = re.sub(r"\s+", "", selector)
    found = []
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if wanted in (re.sub(r"\s+", "", s) for s in selectors.split(",")):
            found.append(body)
    return found


class PaginationActivePageCssTest(SimpleTestCase):
    def test_dojo_css_has_no_cascade_layers(self):
        # The fix relies on dojo.css being unlayered (so it outranks tailwind's layered rules).
        self.assertNotIn("@layer", dojo_css_without_comments())

    def test_active_page_link_text_is_not_the_link_color(self):
        rules = declarations_for(dojo_css_without_comments(), ".pagination > li.active > a")
        self.assertTrue(rules, "dojo.css has no rule for the active pagination link")
        colors = [m.strip() for body in rules for m in re.findall(r"(?:^|;)\s*color\s*:\s*([^;]+)", body)]
        self.assertTrue(colors, "the active pagination link rule sets no text color")
        self.assertNotIn("var(--color-dd-interactive-700)", colors[-1])
