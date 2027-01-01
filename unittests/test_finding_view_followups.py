import base64
import datetime
from unittest.mock import patch

from django.contrib.messages import get_messages
from django.core.exceptions import PermissionDenied
from django.core.files.base import ContentFile
from django.test import RequestFactory
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.file_uploads.models import FileAccessToken, FileUpload
from dojo.finding.ui.views import calculate_possible_related_actions_for_similar_finding
from dojo.labels import get_labels
from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

# A 1x1 PNG.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
)


def _view_only(user, obj, permission):
    if permission != "view":
        raise PermissionDenied


def _may_view_only(user, obj, permission):
    return permission == "view"


@versioned_fixtures
class FindingViewFollowupsTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = self.get_test_admin()
        # A finding in a product of its own, so cross-product cases have something to point at.
        product_type = Product_Type.objects.create(name="followups other org")
        self.other_product = Product.objects.create(name="followups other product", prod_type=product_type, description="x")
        engagement = Engagement.objects.create(
            name="followups other engagement", product=self.other_product,
            target_start=datetime.date(2026, 1, 1), target_end=datetime.date(2026, 2, 1),
        )
        test = Test.objects.create(
            engagement=engagement,
            test_type=Test_Type.objects.get_or_create(name="ZAP Scan")[0],
            target_start=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
            target_end=datetime.datetime(2026, 2, 1, tzinfo=datetime.UTC),
        )
        self.other_finding = Finding.objects.create(
            title="followups other finding", test=test, severity="High", reporter=self.admin, active=True, verified=False,
        )
        # A member of product 2 only (the fixture product that owns finding 2).
        self.member = Dojo_User.objects.create(username="followups_member", is_active=True)
        Finding.objects.get(id=2).test.engagement.product.authorized_users.add(self.member)

    # --- request review -----------------------------------------------------------------------

    def _request_review(self, finding):
        return self.client.post(
            reverse("request_finding_review", args=(finding.id,)),
            {"entry": "please check", "reviewers": [self.admin.id]},
        )

    def test_review_request_on_an_active_finding_needs_view_only(self):
        self.client.force_login(self.admin)
        finding = Finding.objects.get(id=2)
        finding.active = True
        finding.is_mitigated = False
        finding.under_review = False
        finding.save()
        with patch("dojo.finding.ui.views.user_has_permission_or_403", side_effect=_view_only):
            response = self._request_review(finding)
        self.assertEqual(302, response.status_code)
        finding.refresh_from_db()
        self.assertTrue(finding.under_review)

    def test_review_request_that_reopens_a_finding_needs_edit(self):
        self.client.force_login(self.admin)
        finding = Finding.objects.get(id=2)
        finding.active = False
        finding.is_mitigated = True
        finding.under_review = False
        finding.save()
        with patch("dojo.finding.ui.views.user_has_permission_or_403", side_effect=_view_only):
            response = self._request_review(finding)
        self.assertTemplateUsed(response, "403.html")
        finding.refresh_from_db()
        self.assertFalse(finding.active)
        self.assertTrue(finding.is_mitigated)
        self.assertFalse(finding.under_review)

    def _verified_active_finding(self):
        finding = Finding.objects.get(id=2)
        finding.active = True
        finding.is_mitigated = False
        finding.verified = True
        finding.under_review = False
        finding.save()
        return finding

    def test_review_request_by_a_viewer_leaves_verified_unchanged(self):
        self.client.force_login(self.admin)
        finding = self._verified_active_finding()
        with (
            patch("dojo.finding.ui.views.user_has_permission_or_403", side_effect=_view_only),
            patch("dojo.finding.ui.views.user_has_permission", side_effect=_may_view_only),
        ):
            response = self._request_review(finding)
        self.assertEqual(302, response.status_code)
        finding.refresh_from_db()
        self.assertTrue(finding.under_review)
        self.assertTrue(finding.verified)
        self.assertEqual([self.admin.id], list(finding.reviewers.values_list("id", flat=True)))
        self.assertTrue(finding.notes.filter(entry="Review Request: please check").exists())

    def test_review_request_by_an_editor_clears_verified(self):
        self.client.force_login(self.admin)
        finding = self._verified_active_finding()
        response = self._request_review(finding)
        self.assertEqual(302, response.status_code)
        finding.refresh_from_db()
        self.assertTrue(finding.under_review)
        self.assertFalse(finding.verified)

    def test_review_request_does_not_replace_an_open_review(self):
        self.client.force_login(self.admin)
        finding = Finding.objects.get(id=2)
        finding.under_review = True
        finding.save()
        finding.reviewers.set([self.member])
        response = self._request_review(finding)
        self.assertEqual(302, response.status_code)
        self.assertEqual([self.member.id], list(finding.reviewers.values_list("id", flat=True)))

    # --- bulk edit ----------------------------------------------------------------------------

    def test_bulk_edit_recomputes_grades_for_authorized_products_only(self):
        self.client.force_login(self.member)
        with patch("dojo.finding.ui.views.calculate_grade") as calculate_grade:
            response = self.client.post(reverse("finding_bulk_update_all"), {
                "finding_to_update": [2, self.other_finding.id],
                "severity": "Low",
            })
        self.assertEqual(302, response.status_code, response.content[:500])
        graded = {call.args[0] for call in calculate_grade.call_args_list}
        self.assertNotIn(self.other_product.id, graded)
        self.other_finding.refresh_from_db()
        self.assertEqual("High", self.other_finding.severity)
        self.assertEqual("Low", Finding.objects.get(id=2).severity)

    # --- report images ------------------------------------------------------------------------

    def test_image_token_is_only_valid_for_its_user(self):
        upload = FileUpload.objects.create(title="picture.png")
        token = FileAccessToken.objects.create(user=self.admin, file=upload, size="original")

        self.client.force_login(self.member)
        response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
        self.assertTemplateUsed(response, "403.html")
        self.assertFalse(FileAccessToken.objects.filter(pk=token.pk).exists())

    def _image_on(self, finding, content=PNG, name="picture.png"):
        upload = FileUpload(title="picture")
        upload.file.save(name, ContentFile(content), save=True)
        self.addCleanup(upload.delete)
        finding.files.add(upload)
        return FileAccessToken.objects.create(user=self.member, file=upload, size="original")

    def test_image_token_needs_current_access_to_the_finding(self):
        token = self._image_on(self.other_finding)

        self.client.force_login(self.member)
        response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
        self.assertTemplateUsed(response, "403.html")
        self.assertFalse(FileAccessToken.objects.filter(pk=token.pk).exists())

    def test_image_token_works_for_a_member_of_the_finding(self):
        token = self._image_on(Finding.objects.get(id=2))

        self.client.force_login(self.member)
        response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
        self.assertEqual(200, response.status_code)
        self.assertEqual(PNG, b"".join(response.streaming_content))
        self.assertEqual("image/png", response["Content-Type"])
        self.assertEqual("inline", response["Content-Disposition"])
        self.assertEqual("nosniff", response["X-Content-Type-Options"])

    def test_image_type_comes_from_the_content(self):
        self.client.force_login(self.member)
        for content_type, content in (
            ("image/jpeg", b"\xff\xd8\xff\xe0 rest"),
            ("image/gif", b"GIF89a rest"),
            ("image/webp", b"RIFF\x00\x00\x00\x00WEBPVP8 "),
            ("image/avif", b"\x00\x00\x00\x20ftypavif rest"),
            ("image/avif", b"\x00\x00\x00\x20ftypavis rest"),
            ("image/bmp", b"BM rest"),
        ):
            with self.subTest(content_type):
                token = self._image_on(Finding.objects.get(id=2), content)
                response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
                self.assertEqual(200, response.status_code)
                self.assertEqual(content_type, response["Content-Type"])
                self.assertEqual(content, b"".join(response.streaming_content))

    def test_a_file_that_is_not_an_image_is_not_displayed(self):
        self.client.force_login(self.member)
        for content in (b"<html><script>alert(1)</script></html>", b"<svg onload='alert(1)'/>", b""):
            with self.subTest(content):
                token = self._image_on(Finding.objects.get(id=2), content)
                response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
                self.assertEqual(404, response.status_code)

    def test_an_upload_without_a_file_is_not_found(self):
        token = self._image_on(Finding.objects.get(id=2))
        FileUpload.objects.filter(pk=token.file_id).update(file="")
        self.client.force_login(self.member)
        response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
        self.assertEqual(404, response.status_code)

    def test_an_image_missing_from_storage_is_not_found(self):
        token = self._image_on(Finding.objects.get(id=2))
        token.file.file.storage.delete(token.file.file.name)
        self.client.force_login(self.member)
        response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
        self.assertEqual(404, response.status_code)

    # --- duplicate cluster --------------------------------------------------------------------

    def _link_as_duplicate(self):
        finding = Finding.objects.get(id=2)
        self.other_finding.duplicate = True
        self.other_finding.duplicate_finding = finding
        self.other_finding.active = False
        self.other_finding.save(dedupe_option=False)
        return finding

    def test_duplicate_cluster_shows_only_findings_the_user_may_view(self):
        finding = self._link_as_duplicate()
        self.client.force_login(self.member)
        response = self.client.get(reverse("view_finding", args=(finding.id,)))
        self.assertEqual(200, response.status_code)
        self.assertNotIn(self.other_finding.id, [member.id for member in response.context["duplicate_cluster"]])

        # The panel lists only the finding's own product, the members Set as Original moves, so a user who can read
        # the other product does not see the duplicate there either.
        self.client.force_login(self.admin)
        response = self.client.get(reverse("view_finding", args=(finding.id,)))
        cluster = [member.id for member in response.context["duplicate_cluster"]]
        self.assertNotIn(self.other_finding.id, cluster)
        self.assertIn(3, cluster)

    def test_duplicate_cluster_api_shows_only_findings_the_user_may_view(self):
        finding = self._link_as_duplicate()
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.get_or_create(user=self.member)[0].key)
        response = client.get(reverse("finding-get-duplicate-cluster", args=(finding.id,)))
        self.assertEqual(200, response.status_code, response.content[:500])
        ids = [row["id"] for row in response.json()]
        self.assertNotIn(self.other_finding.id, ids)
        # The fixture's own-product duplicates of finding 2 are still listed.
        self.assertIn(3, ids)

    # --- original in another product ----------------------------------------------------------

    def _point_at_other_product(self):
        # The state an engagement move leaves behind: finding 2 is a duplicate of a finding in another product.
        finding = Finding.objects.get(id=2)
        Engagement.objects.filter(id=finding.test.engagement_id).update(deduplication_on_engagement=False)
        finding.duplicate = True
        finding.duplicate_finding = self.other_finding
        finding.active = False
        finding.save(dedupe_option=False)
        own = Finding.objects.create(
            title="followups own finding", test=finding.test, severity="High", reporter=self.admin, active=True,
        )
        return finding, own

    @staticmethod
    def _original_elsewhere_refusal(finding):
        return get_labels().ASSET_FINDING_ORIGINAL_ELSEWHERE_REFUSAL_MESSAGE % {"finding": finding.id}

    def _assert_other_finding_untouched(self):
        self.other_finding.refresh_from_db()
        self.assertFalse(self.other_finding.duplicate)
        self.assertIsNone(self.other_finding.duplicate_finding)
        self.assertTrue(self.other_finding.active)

    def test_set_as_original_refuses_an_original_in_another_product(self):
        finding, own = self._point_at_other_product()
        self.client.force_login(self.member)
        response = self.client.post(reverse("set_finding_as_original", args=(finding.id, own.id)))
        # The page redirects back and flashes why, like the route's other refusals.
        self.assertEqual(302, response.status_code)
        self.assertEqual(
            [self._original_elsewhere_refusal(finding)], [str(m) for m in get_messages(response.wsgi_request)],
        )
        self._assert_other_finding_untouched()

    def test_set_as_original_api_refuses_an_original_in_another_product(self):
        finding, own = self._point_at_other_product()
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.get_or_create(user=self.member)[0].key)
        response = client.post(reverse("finding-set-finding-as-original", args=(finding.id, own.id)))
        self.assertEqual(400, response.status_code, response.content[:500])
        self.assertEqual({"detail": self._original_elsewhere_refusal(finding)}, response.json())
        self._assert_other_finding_untouched()

    def test_finding_pages_hide_an_original_in_another_product(self):
        finding, _ = self._point_at_other_product()
        # The hidden original has another duplicate, in its own product: the panel neither lists nor counts it.
        other_duplicate = Finding.objects.create(
            title="followups other duplicate", test=self.other_finding.test, severity="High", reporter=self.admin,
            active=False, duplicate=True, duplicate_finding=self.other_finding,
        )
        self.client.force_login(self.member)
        for name in ("view_finding", "edit_finding"):
            response = self.client.get(reverse(name, args=(finding.id,)))
            self.assertEqual(200, response.status_code, name)
            self.assertNotContains(response, "Followups Other Finding", msg_prefix=name)
            self.assertNotContains(response, f'href="{reverse("view_finding", args=(self.other_finding.id,))}"', msg_prefix=name)
            self.assertNotContains(response, "Followups Other Duplicate", msg_prefix=name)
            self.assertNotContains(response, f'href="{reverse("view_finding", args=(other_duplicate.id,))}"', msg_prefix=name)
            if name == "view_finding":
                # The heading counts only the rows the panel shows: finding 2, not its hidden original or the
                # original's duplicate in the other product.
                self.assertContains(response, "Duplicate Cluster (1)", msg_prefix=name)
                # No row points at an original the page does not show: not finding 2's own row, and not the fixture's
                # orphan duplicate (finding 125) in Similar Findings, which has no original at all.
                self.assertNotContains(response, "This finding is a duplicate of the same original above", msg_prefix=name)

    def test_duplicate_cluster_api_lists_only_the_findings_own_product(self):
        finding, _ = self._point_at_other_product()
        Finding.objects.create(
            title="followups other duplicate", test=self.other_finding.test, severity="High", reporter=self.admin,
            active=False, duplicate=True, duplicate_finding=self.other_finding,
        )
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.get_or_create(user=self.admin)[0].key)
        response = client.get(reverse("finding-get-duplicate-cluster", args=(finding.id,)))
        self.assertEqual(200, response.status_code, response.content[:500])
        # Even a user who can read both products gets only the cluster members in the finding's own product.
        self.assertEqual([finding.id], [row["id"] for row in response.json()])

    def _similar_menu(self, finding, similar):
        request = RequestFactory().get(reverse("view_finding", args=(finding.id,)))
        request.user = self.admin
        return calculate_possible_related_actions_for_similar_finding(request, finding, similar)

    def _similar_actions(self, finding, similar):
        return [action["action"] for action in self._similar_menu(finding, similar)]

    def test_similar_findings_menu_withholds_set_as_original_while_the_original_is_in_another_product(self):
        finding, own = self._point_at_other_product()
        actions = self._similar_actions(Finding.objects.get(id=finding.id), own)
        self.assertNotIn("set_finding_as_original", actions)
        # Mark as Duplicate lands the row under the cluster root, which is in another product: the route 404s on it.
        self.assertNotIn("mark_finding_duplicate", actions)
        # Back in the page finding's product, the routes accept both again, so the menu offers them.
        Engagement.objects.filter(id=self.other_finding.test.engagement_id).update(product=finding.test.engagement.product)
        actions = self._similar_actions(Finding.objects.get(id=finding.id), own)
        self.assertIn("set_finding_as_original", actions)
        self.assertIn("mark_finding_duplicate", actions)

    def test_similar_findings_menu_gives_the_other_product_as_the_reason(self):
        finding, own = self._point_at_other_product()
        menu = self._similar_menu(Finding.objects.get(id=finding.id), own)
        self.assertEqual(["None"], [action["action"] for action in menu])
        self.assertEqual(str(get_labels().ASSET_FINDING_ORIGINAL_ELSEWHERE_MESSAGE), menu[0]["reason"])
        self.assertNotIn("deduplication on engagement", menu[0]["reason"])
