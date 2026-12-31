"""
The DataTables search box must say that it only filters the current page.

Every list view renders one server-side page of results and then enhances the
table with DataTables (``dom: 'Bfrtip'``), whose built-in search input filters
only the rows already in the DOM. With DataTables' default "Search:" label,
users reasonably read it as a search across all results, conclude the item
they are looking for does not exist, and file a support issue (#13205).

base.html therefore sets DataTables' language defaults once, for every table:
the label reads "Filter this page:" and the placeholder spells out that only
the rows shown on the page are matched. The defaults script has to run after
dataTables.min.js is loaded and before any template initialises its table,
which is why it lives in base.html next to the DataTables script tags.
"""

from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

BASE_TEMPLATE = Path(settings.DOJO_ROOT) / "templates" / "base.html"


class DataTablesSearchLabelTest(SimpleTestCase):
    def setUp(self):
        self.template = BASE_TEMPLATE.read_text(encoding="utf-8")

    def test_search_box_is_labelled_as_a_page_filter(self):
        self.assertIn('{% trans "Filter this page:" as datatables_search_label %}', self.template)
        self.assertIn(
            '{% trans "Rows shown on this page only" as datatables_search_placeholder %}',
            self.template,
        )
        self.assertIn('search: "{{ datatables_search_label|escapejs }}"', self.template)
        self.assertIn(
            'searchPlaceholder: "{{ datatables_search_placeholder|escapejs }}"',
            self.template,
        )

    def test_defaults_are_set_after_datatables_loads(self):
        datatables_script = self.template.index("datatables.net/js/dataTables.min.js")
        defaults = self.template.index("$.fn.dataTable.defaults")
        self.assertGreater(
            defaults,
            datatables_script,
            "DataTables defaults must be set after dataTables.min.js is loaded",
        )
