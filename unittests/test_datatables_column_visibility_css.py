"""
The DataTables "Column visibility" popover must be styled by datatables-dd.css.

base.html loads DataTables Buttons without any styling package; datatables-dd.css styles Buttons' own dt-* markup.
It had no rules for the popover, so:

- `div.dt-button-collection` rendered with `position: static` and no background. Buttons only positions the popover
  below its button when the stylesheet makes it `position: absolute`; otherwise it laid out inline across the button
  bar and covered the Column visibility button itself.
- Buttons marks the items of visible columns with `dt-button-active` (its own default class), but the file only styled
  `.active`, the Bootstrap integration's class, so visible and hidden columns looked identical.
"""

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

DATATABLES_CSS = Path(settings.DOJO_ROOT) / "static" / "dojo" / "css" / "datatables-dd.css"


def css_without_comments():
    return re.sub(r"/\*.*?\*/", "", DATATABLES_CSS.read_text(encoding="utf-8"), flags=re.DOTALL)


def declarations(css, selector_pattern):
    """Return {property: value} merged from every top-level rule with a selector matching `selector_pattern`."""
    found = {}
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if any(re.fullmatch(selector_pattern, " ".join(s.split())) for s in selectors.split(",")):
            for prop, value in re.findall(r"([\w-]+)\s*:\s*([^;]+)", body):
                found[prop.strip()] = value.strip()
    return found


class DataTablesColumnVisibilityCssTest(SimpleTestCase):
    def setUp(self):
        self.css = css_without_comments()

    def test_popover_floats_above_the_page(self):
        rules = declarations(self.css, r"(div\.dt-container )?div\.dt-button-collection")
        # fixed, not absolute: an absolute popover is clipped by the .table-responsive panel (overflow: auto)
        # around most tables, which hid most of the column list on a short table.
        self.assertEqual(rules.get("position"), "fixed", "popover is not fixed-positioned")
        self.assertIn("z-index", rules)
        background = rules.get("background-color", rules.get("background", ""))
        self.assertTrue(background, "popover has no background")
        self.assertNotIn("transparent", background)

    def test_popover_backdrop_covers_the_viewport(self):
        # Buttons closes the popover on a click on this element, so it must cover the page.
        rules = declarations(self.css, r"div\.dt-button-background")
        self.assertEqual(rules.get("position"), "fixed")
        self.assertEqual(rules.get("inset"), "0")

    def test_visible_columns_are_marked(self):
        active = declarations(self.css, r".*\.dt-button-collection .*\.dt-button\.dt-button-active.*")
        self.assertTrue(active, "no style for the items of visible columns (dt-button-active)")
