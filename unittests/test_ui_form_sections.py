"""
Long forms come in titled sections with a button bar that stays on screen.

A form lists its sections in ``sections``; the ``form_sections`` filter places every visible field
in one of them (globs allowed, leftovers in a last "Other fields" section) and sizes it for the
section's grid. The save button is named for what it saves.
"""

import re

from django import forms
from django.urls import reverse

from dojo.labels import get_labels
from dojo.models import Engagement, Finding, Product, Test, User
from dojo.templatetags.event_tags import field_size, form_sections
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


class SampleForm(forms.Form):
    title = forms.CharField(max_length=100)
    notes = forms.CharField(widget=forms.Textarea)
    active = forms.BooleanField(required=False)
    score_a = forms.IntegerField()
    score_b = forms.FloatField()
    when = forms.DateField()
    kind = forms.ChoiceField(choices=[("a", "A")])
    tags = forms.MultipleChoiceField(choices=[("a", "A")])
    link = forms.URLField()
    long_name = forms.CharField(max_length=500)
    extra = forms.CharField(max_length=20)
    hidden = forms.CharField(widget=forms.HiddenInput)


def names(section):
    return [field.name for field, _size in section["fields"]]


class FormSectionsFilterTest(DojoTestCase):
    def test_a_form_without_sections_renders_as_one_plain_block(self):
        sections = form_sections(SampleForm())
        self.assertEqual(len(sections), 1)
        self.assertIsNone(sections[0]["title"])
        self.assertFalse(sections[0]["grid"])
        self.assertNotIn("hidden", names(sections[0]))
        self.assertEqual({size for _field, size in sections[0]["fields"]}, {""})

    def test_fields_go_to_the_first_matching_section_in_pattern_order(self):
        form = SampleForm()
        form.sections = (("Main", ("kind", "title")), ("Scores", ("score_*",)), ("Empty", ("nothing",)), ("Rest", ("active", "score_a")))
        sections = form_sections(form)
        self.assertEqual([s["title"] for s in sections], ["Main", "Scores", "Rest", "Other fields"])
        self.assertEqual(names(sections[0]), ["kind", "title"])
        self.assertEqual(names(sections[1]), ["score_a", "score_b"])
        self.assertEqual(names(sections[2]), ["active"])
        self.assertEqual(names(sections[3]), ["notes", "when", "tags", "link", "long_name", "extra"])
        self.assertTrue(all(s["grid"] for s in sections))
        self.assertEqual([s["anchor"] for s in sections], [f"dd-section-form-{n}" for n in range(1, 5)])

    def test_a_single_catch_all_section_has_no_title(self):
        form = SampleForm(prefix="profile")
        form.sections = ((None, ("*",)),)
        sections = form_sections(form)
        self.assertEqual(len(sections), 1)
        self.assertIsNone(sections[0]["title"])
        self.assertTrue(sections[0]["grid"])
        self.assertEqual(sections[0]["anchor"], "dd-section-profile-1")

    def test_a_missing_form_gives_no_sections(self):
        self.assertEqual(form_sections(""), [])

    def test_field_sizes(self):
        form = SampleForm()
        sizes = {name: field_size(form[name]) for name in form.fields if name != "hidden"}
        self.assertEqual(sizes, {
            "title": "short", "notes": "wide", "active": "check", "score_a": "short", "score_b": "short",
            "when": "short", "kind": "short", "tags": "wide", "link": "wide", "long_name": "wide", "extra": "short",
        })


def action_bar(html):
    bars = re.findall(r'<div class="dd-form-actions">(.*?)</div>', html, re.DOTALL)
    return bars[0] if len(bars) == 1 else None


@versioned_fixtures
class LongFormPagesTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return response.content.decode()

    def test_finding_edit_has_sections_and_a_save_finding_input(self):
        html = self.page(reverse("edit_finding", args=(Finding.objects.first().id,)))
        self.assertIn('class="dd-form-section"', html)
        self.assertIn(">Remediation</h4>", html)
        bar = action_bar(html)
        self.assertIsNotNone(bar)
        self.assertRegex(bar, r'<input class="btn btn-primary" name="_Finished" type="submit" value="Save finding"')

    def test_add_findings_offers_save_and_add_another(self):
        html = self.page(reverse("add_findings", args=(Test.objects.first().id,)))
        bar = action_bar(html)
        self.assertIn('name="_Finished"', bar)
        self.assertIn("Save and add another", bar)

    def test_new_engagement_saves_with_one_primary_button(self):
        html = self.page(reverse("new_eng_for_prod", args=(Product.objects.first().id,)))
        bar = action_bar(html)
        self.assertEqual(re.findall(r'class="btn btn-primary"[^>]*id="([^"]+)"', bar), ["id_save_engagement"])
        self.assertIn('name="_Add Tests"', bar)
        self.assertIn('name="_Import Scan Results"', bar)
        self.assertLess(bar.index("id_save_engagement"), bar.index("_Add Tests"))

    def test_system_settings_has_a_section_jump_nav(self):
        html = self.page(reverse("system_settings"))
        self.assertIn('<nav class="dd-form-jump"', html)
        self.assertIn(">Deduplication</a>", html)
        self.assertIn("Save settings", action_bar(html))

    def test_asset_forms_save_with_the_relabelled_name(self):
        label = str(get_labels().ASSET_SAVE_LABEL)
        for url in (reverse("new_product"), reverse("edit_product", args=(Product.objects.first().id,))):
            with self.subTest(url=url):
                self.assertIn(f'type="submit" value="{label}"', action_bar(self.page(url)))

    def test_other_forms_name_their_save_button(self):
        for url, text in (
            (reverse("edit_engagement", args=(Engagement.objects.first().id,)), "Save engagement"),
            (reverse("edit_test", args=(Test.objects.first().id,)), "Save test"),
            (reverse("view_profile"), "Save profile"),
            (reverse("import_scan_results", args=(Engagement.objects.first().id,)), "Import"),
        ):
            with self.subTest(url=url):
                self.assertIn(text, action_bar(self.page(url)))
