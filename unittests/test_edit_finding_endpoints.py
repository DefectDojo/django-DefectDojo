"""
Tests for location add/remove behaviour on the Edit Finding view.

Covers two bugs introduced in the locations refactor (PR #14198):
1. Existing locations were not pre-selected in the edit form (Meta.exclude
   prevents Django from auto-populating the custom field from the instance).
2. Removing a selected location had no effect because add_locations() always
   unioned the submitted selection with the pre-existing locations.

The form field and the POST key keep their legacy name, ``endpoints``.
"""

import logging
from datetime import date
from types import SimpleNamespace

from django.test import TestCase
from django.urls import reverse
from django.utils.timezone import now

from dojo.finding.helper import add_locations
from dojo.location.models import Location, LocationFindingReference
from dojo.models import (
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
    User,
)
from dojo.url.models import URL

logger = logging.getLogger(__name__)


def _make_form(locations_qs, date_value=None):
    """Return a minimal form-like object accepted by add_locations()."""
    return SimpleNamespace(
        endpoints_to_add_list=[],
        cleaned_data={
            "endpoints": locations_qs,
            "date": date_value or date.today(),
        },
    )


def _product_location(product, value):
    """A URL location the product references, as the edit form offers it."""
    location = URL.create_location_from_value(value).location
    location.associate_with_product(product)
    return location


def _finding_locations(finding):
    return set(Location.objects.filter(findings__finding=finding))


class TestAddLocations(TestCase):

    """Unit tests for finding.helper.add_locations()."""

    def setUp(self):
        product_type = Product_Type.objects.create(name="PT")
        self.product = Product.objects.create(name="P", prod_type=product_type, description="Test product")
        engagement = Engagement.objects.create(
            name="E", product=self.product, target_start=now(), target_end=now(),
        )
        test_type = Test_Type.objects.create(name="TT")
        self.test = Test.objects.create(
            engagement=engagement, test_type=test_type,
            target_start=now(), target_end=now(),
        )
        user = User.objects.create_user(username="u1", password="pass")  # noqa: S106
        self.finding = Finding.objects.create(
            title="F", severity="High", test=self.test, reporter=user,
        )
        self.loc1 = _product_location(self.product, "https://host1.example.com")
        self.loc2 = _product_location(self.product, "https://host2.example.com")

    def test_add_location(self):
        """Submitting a location that is not yet on the finding adds it."""
        form = _make_form(Location.objects.filter(pk=self.loc1.pk))
        add_locations(self.finding, form)
        self.assertIn(self.loc1, _finding_locations(self.finding))

    def test_keep_existing_location(self):
        """Re-submitting an already-associated location keeps it, once."""
        self.loc1.associate_with_finding(self.finding)

        form = _make_form(Location.objects.filter(pk=self.loc1.pk))
        add_locations(self.finding, form)

        self.assertEqual(LocationFindingReference.objects.filter(finding=self.finding, location=self.loc1).count(), 1)

    def test_returns_the_submitted_selection(self):
        """The return value is the submitted selection, which the edit view keeps and removes the rest by."""
        self.loc1.associate_with_finding(self.finding)

        form = _make_form(Location.objects.filter(pk=self.loc2.pk))
        associated = add_locations(self.finding, form, replace=True)

        self.assertEqual(associated, {self.loc2})
        self.assertIn(self.loc2, _finding_locations(self.finding))

    def test_reference_created_on_add(self):
        """A LocationFindingReference is created on the finding's test when a location is added."""
        form = _make_form(Location.objects.filter(pk=self.loc1.pk))
        add_locations(self.finding, form)

        self.assertTrue(
            LocationFindingReference.objects.filter(finding=self.finding, location=self.loc1, test=self.test).exists(),
        )


class TestEditFindingLocationView(TestCase):

    """View-level tests for EditFinding location handling."""

    def _minimal_post_data(self, **overrides):
        data = {
            "title": self.finding.title,
            "date": "2024-01-01",
            "severity": "High",
            "description": "Test description",
            "active": "on",
            "verified": "",
            "false_p": "",
            "duplicate": "",
            "out_of_scope": "",
            "endpoints": [],
            "endpoints_to_add": "",
            "vulnerability_ids": "",
            "references": "",
            "mitigation": "",
            "impact": "",
            "steps_to_reproduce": "",
            "severity_justification": "",
        }
        data.update(overrides)
        return data

    def setUp(self):
        self.user = User.objects.create_user(
            username="tester", password="pass",  # noqa: S106
            is_staff=True, is_superuser=True,
        )
        self.client.force_login(self.user)
        product_type = Product_Type.objects.create(name="PT")
        self.product = Product.objects.create(name="P", prod_type=product_type, description="Test product")
        engagement = Engagement.objects.create(
            name="E", product=self.product, target_start=now(), target_end=now(),
        )
        test_type = Test_Type.objects.create(name="TT")
        self.test_obj = Test.objects.create(
            engagement=engagement, test_type=test_type,
            target_start=now(), target_end=now(),
        )
        self.finding = Finding.objects.create(
            title="Location Test Finding",
            severity="High",
            test=self.test_obj,
            reporter=self.user,
        )
        self.location = _product_location(self.product, "https://vuln.example.com")
        self.url = reverse("edit_finding", args=[self.finding.id])

    def test_get_preselects_existing_locations(self):
        """GET edit form has existing locations pre-selected as initial values."""
        self.location.associate_with_finding(self.finding)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        initial = list(response.context["form"].fields["endpoints"].initial)
        self.assertIn(self.location, initial)

    def test_get_preselects_multiple_locations(self):
        """GET edit form pre-selects all associated locations, not just the first."""
        location2 = _product_location(self.product, "https://vuln2.example.com")
        self.location.associate_with_finding(self.finding)
        location2.associate_with_finding(self.finding)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        initial = list(response.context["form"].fields["endpoints"].initial)
        self.assertIn(self.location, initial)
        self.assertIn(location2, initial)

    def test_get_no_locations_when_none_associated(self):
        """GET edit form initial is empty when no locations are associated."""
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        initial = list(response.context["form"].fields["endpoints"].initial)
        self.assertEqual(initial, [])

    def test_post_removes_deselected_location(self):
        """POST with an empty selection removes the previously-associated location and its reference."""
        self.location.associate_with_finding(self.finding)

        response = self.client.post(self.url, self._minimal_post_data())

        self.assertIn(response.status_code, [200, 302])
        self.assertNotIn(self.location, _finding_locations(self.finding))
        self.assertFalse(LocationFindingReference.objects.filter(finding=self.finding, location=self.location).exists())

    def test_post_keeps_selected_location(self):
        """POST with a location still selected keeps it on the finding."""
        self.location.associate_with_finding(self.finding)

        data = self._minimal_post_data(endpoints=[self.location.pk])
        response = self.client.post(self.url, data)

        self.assertIn(response.status_code, [200, 302])
        self.assertIn(self.location, _finding_locations(self.finding))

    def test_post_keeps_all_selected_locations(self):
        """POST that keeps all locations selected preserves all of them."""
        location2 = _product_location(self.product, "https://vuln2.example.com")
        self.location.associate_with_finding(self.finding)
        location2.associate_with_finding(self.finding)

        data = self._minimal_post_data(endpoints=[self.location.pk, location2.pk])
        response = self.client.post(self.url, data)

        self.assertIn(response.status_code, [200, 302])
        self.assertEqual(_finding_locations(self.finding), {self.location, location2})

    def test_post_switches_location(self):
        """Deselecting one location and selecting another replaces it."""
        location2 = _product_location(self.product, "https://vuln2.example.com")
        self.location.associate_with_finding(self.finding)

        data = self._minimal_post_data(endpoints=[location2.pk])
        response = self.client.post(self.url, data)

        self.assertIn(response.status_code, [200, 302])
        self.assertEqual(_finding_locations(self.finding), {location2})


class TestEditFindingComponentView(TestCase):

    """
    Regression tests for SC-13073: editing a finding to remove its component must
    store NULL (not an empty string) so the finding groups with other component-less
    findings instead of landing in a separate "None" group.
    """

    def _minimal_post_data(self, **overrides):
        data = {
            "title": self.finding.title,
            "date": "2024-01-01",
            "severity": "High",
            "description": "Test description",
            "active": "on",
            "verified": "",
            "false_p": "",
            "duplicate": "",
            "out_of_scope": "",
            "endpoints": [],
            "endpoints_to_add": "",
            "vulnerability_ids": "",
            "references": "",
            "mitigation": "",
            "impact": "",
            "steps_to_reproduce": "",
            "severity_justification": "",
        }
        data.update(overrides)
        return data

    def setUp(self):
        self.user = User.objects.create_user(
            username="tester", password="pass",  # noqa: S106
            is_staff=True, is_superuser=True,
        )
        self.client.force_login(self.user)
        product_type = Product_Type.objects.create(name="PT")
        self.product = Product.objects.create(name="P", prod_type=product_type, description="Test product")
        engagement = Engagement.objects.create(
            name="E", product=self.product, target_start=now(), target_end=now(),
        )
        test_type = Test_Type.objects.create(name="TT")
        self.test_obj = Test.objects.create(
            engagement=engagement, test_type=test_type,
            target_start=now(), target_end=now(),
        )
        self.finding = Finding.objects.create(
            title="Component Test Finding",
            severity="High",
            test=self.test_obj,
            reporter=self.user,
            component_name="django",
            component_version="4.2",
        )
        self.url = reverse("edit_finding", args=[self.finding.id])

    def test_clearing_component_stores_null(self):
        """Submitting blank component fields stores NULL rather than an empty string."""
        response = self.client.post(self.url, self._minimal_post_data(component_name="", component_version=""))

        self.assertIn(response.status_code, [200, 302])
        self.finding.refresh_from_db()
        self.assertIsNone(self.finding.component_name)
        self.assertIsNone(self.finding.component_version)

    def test_setting_component_persists(self):
        """A non-empty component value is still saved as-is."""
        response = self.client.post(self.url, self._minimal_post_data(component_name="requests", component_version="2.0"))

        self.assertIn(response.status_code, [200, 302])
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.component_name, "requests")
        self.assertEqual(self.finding.component_version, "2.0")
