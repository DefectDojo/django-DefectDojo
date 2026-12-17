import logging
import random
from pathlib import Path

from django.conf import settings
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse

from dojo.models import Finding, Product
from unittests.dojo_test_case import DojoAPITestCase, get_unit_tests_scans_path, versioned_fixtures

logger = logging.getLogger(__name__)


@versioned_fixtures
class TagTests(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self, *args, **kwargs):
        super().setUp()
        self.login_as_admin()
        self.zap_sample5_filename = get_unit_tests_scans_path("zap") / "5_zap_sample_one.xml"
        self.generic_sample_with_tags_filename = get_unit_tests_scans_path("generic") / "generic_report1.json"
        self.generic_sample_with_more_tags_filename = get_unit_tests_scans_path("generic") / "generic_report1_more_tags.json"

    def test_create_product_with_tags(self, expected_status_code: int = 201):
        product_id = Product.objects.all().first().id
        product_details = self.get_product_api(product_id)

        del product_details["id"]

        product_details["name"] = "tags test " + str(random.randint(1, 9999))  # noqa: S311
        product_details["tags"] = ["tag1", "tag2"]
        response = self.post_new_product_api(product_details, expected_status_code=expected_status_code)

        self.assertEqual(response["tags"], product_details["tags"])

    def test_put_product_with_tags(self):
        product_id = Product.objects.all().first().id
        product_details = self.get_product_api(product_id)

        del product_details["id"]

        product_details["name"] = "tags test " + str(random.randint(1, 9999))  # noqa: S311
        product_details["tags"] = ["tag4", "tag5"]
        response = self.put_product_api(product_id, product_details, expected_status_code=200)

        self.assertEqual(response["tags"], product_details["tags"])

    def test_patch_product_with_tags(self):
        product_id = Product.objects.all().first().id
        product_details = self.get_product_api(product_id)

        del product_details["id"]

        product_details["tags"] = ["tag9", "tag10"]
        response = self.patch_product_api(product_id, product_details, expected_status_code=200)

        self.assertEqual(response["tags"], product_details["tags"])

    def test_patch_product_with_invalid_tags(self):
        product_id = Product.objects.all().first().id

        product_details = {"tags": ["'tag9"]}
        self.patch_product_api(product_id, product_details, expected_status_code=400)
        product_details["tags"] = ["tag 10"]
        self.patch_product_api(product_id, product_details, expected_status_code=400)
        product_details["tags"] = ["tagA,tagB"]
        # since https://github.com/DefectDojo/django-DefectDojo/pull/12434 tags are split again by commas
        response = self.patch_product_api(product_id, product_details, expected_status_code=200)
        self.assertEqual(response["tags"], ["tagA", "tagB"])

    def create_finding_with_tags(self, tags: list[str], expected_status_code: int = 201):
        finding_id = Finding.objects.all().first().id
        finding_details = self.get_finding_api(finding_id)

        del finding_details["id"]

        finding_details["title"] = "tags test " + str(random.randint(1, 9999))  # noqa: S311
        finding_details["tags"] = tags
        response = self.post_new_finding_api(finding_details, expected_status_code=expected_status_code)

        return response["id"] if expected_status_code == 201 else 0

    def test_finding_get_tags(self):
        tags = ["tag1", "tag2"]
        finding_id = self.create_finding_with_tags(tags)
        response = self.get_finding_tags_api(finding_id)

        self.assertEqual(len(tags), len(response.get("tags", None)))
        for tag in tags:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_finding_filter_tags(self):
        tags = ["tag1", "tag2"]
        self.create_finding_with_tags(tags)

        tags2 = ["tag1", "tag3"]
        self.create_finding_with_tags(tags2)

        response = self.get_finding_api_filter_tags("tag1")
        self.assertEqual(response["count"], 2)

        response = self.get_finding_api_filter_tags("tag2")
        self.assertEqual(response["count"], 1)

        response = self.get_finding_api_filter_tags("tag2,tag3")
        self.assertEqual(response["count"], 2)

        response = self.get_finding_api_filter_tags("tag4")
        self.assertEqual(response["count"], 0)
        # Test the tags__and filter for a case with no matches
        response = self.get_finding_api_filter_tags("tag2,tag3", parameter="tags__and")
        self.assertEqual(response["count"], 0)
        # Test the tags__and filter for a case with one exact match
        response = self.get_finding_api_filter_tags("tag1,tag2", parameter="tags__and")
        self.assertEqual(response["count"], 1)

    def test_finding_post_tags(self):
        # create finding
        tags = ["tag1", "tag2"]
        finding_id = self.create_finding_with_tags(tags)

        # post tags. POST will ADD tags to existing tags (which is possibly not REST compliant?)
        tags_new = ["tag3", "tag4"]
        response = self.post_finding_tags_api(finding_id, tags_new)
        tags_merged = list(set(tags) | set(tags_new))
        self.assertEqual(len(tags_merged), len(response.get("tags")))
        for tag in tags_merged:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_finding_post_tags_overlap(self):
        # create finding
        tags = ["tag1", "tag2"]
        finding_id = self.create_finding_with_tags(tags)

        # post tags. POST will ADD tags to existing tags (which is possibly not REST compliant?)
        tags_new = ["tag2", "tag3"]
        response = self.post_finding_tags_api(finding_id, tags_new)
        tags_merged = list(set(tags) | set(tags_new))
        self.assertEqual(len(tags_merged), len(response.get("tags")))
        for tag in tags_merged:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_finding_put_remove_tags(self):
        # create finding
        tags = ["tag1", "tag2"]
        finding_id = self.create_finding_with_tags(tags)

        # post tags. PUT will remove any tags that exist
        tags_remove = ["tag1"]
        response = self.put_finding_remove_tags_api(finding_id, tags_remove)

        # for some reason this method returns just a message, not the remaining tags
        self.assertEqual(response["success"], "Tag(s) Removed")

        # retrieve finding and check
        tags_merged = list(set(tags) - set(tags_remove))
        response = self.get_finding_tags_api(finding_id)
        self.assertEqual(len(tags_merged), len(response.get("tags")))
        for tag in tags_merged:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_finding_put_remove_tags_all(self):
        # create finding
        tags = ["tag1", "tag2"]
        finding_id = self.create_finding_with_tags(tags)

        # post tags. PUT will remove any tags that exist
        tags_remove = tags
        response = self.put_finding_remove_tags_api(finding_id, tags_remove)

        # for some reason this method returns just a message, not the remaining tags
        self.assertEqual(response["success"], "Tag(s) Removed")

        # retrieve finding and check
        tags_merged = list(set(tags) - set(tags_remove))
        response = self.get_finding_tags_api(finding_id)
        self.assertEqual(len(tags_merged), len(response.get("tags")))
        for tag in tags_merged:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_finding_put_remove_tags_non_existent(self):
        # create finding
        tags = ["tag1", "tag2"]
        finding_id = self.create_finding_with_tags(tags)

        # post tags. PUT will throw an error on non-existent tag to be removed (which is maybe not what we want?)
        tags_remove = ["tag5"]
        response = self.put_finding_remove_tags_api(finding_id, tags_remove, expected_response_status_code=400)

        # for some reason this method returns just a message, not the remaining tags
        self.assertEqual(response["error"], "'tag5' is not a valid tag in list '['tag1', 'tag2']'")

        # retrieve finding and check
        tags_merged = list(set(tags) - set(tags_remove))
        response = self.get_finding_tags_api(finding_id)
        self.assertEqual(len(tags_merged), len(response.get("tags")))
        for tag in tags_merged:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_finding_patch_remove_tags(self):
        # has same logic as PUT
        return self.test_finding_put_remove_tags()

    def test_finding_patch_remove_tags_all(self):
        return self.test_finding_put_remove_tags_all()

    def test_finding_patch_remove_tags_non_existent(self):
        return self.test_finding_put_remove_tags_non_existent()

    def test_finding_create_tags_with_commas(self):
        tags = ["one,two"]
        finding_id = self.create_finding_with_tags(tags)
        response = self.get_finding_tags_api(finding_id)

        # since https://github.com/DefectDojo/django-DefectDojo/pull/12434 tags are split again by commas
        self.assertEqual(["one", "two"], response.get("tags"))
        self.assertEqual(2, len(response.get("tags")))
        self.assertIn("one", str(response["tags"]))
        self.assertIn("two", str(response["tags"]))

    def test_finding_create_tags_with_spaces(self):
        tags = ["one two"]
        self.create_finding_with_tags(tags, expected_status_code=400)

    def test_finding_create_tags_with_double_quotes(self):
        tags = ['"one-two"']
        self.create_finding_with_tags(tags, expected_status_code=400)

    def test_finding_create_tags_with_single_quotes(self):
        tags = ["'one-two'"]
        self.create_finding_with_tags(tags, expected_status_code=400)

    # Regression: "tags": "" (a tag list in string form) answered a 500 instead of clearing the tags
    def test_finding_patch_tags_empty_string_clears_tags(self):
        finding = Finding.objects.all().first()
        url = reverse("finding-detail", args=(finding.id,))
        for submitted in ("", "   "):
            with self.subTest(submitted=submitted):
                finding.tags = ["tag1", "tag2"]
                finding.save()
                response = self.client.patch(url, {"tags": submitted}, format="json")
                self.assertEqual(200, response.status_code, response.content[:1000])
                persisted = sorted(tag.name for tag in Finding.objects.get(id=finding.id).tags.all())
                self.assertEqual([], persisted, msg=f"expected no tags, persisted={persisted}")

    def test_finding_patch_tags_string_form(self):
        finding = Finding.objects.all().first()
        url = reverse("finding-detail", args=(finding.id,))
        cases = [
            ('["tag3", "tag4"]', 200, None),
            ("not json", 400, "Invalid json list"),
            ("{}", 400, "Expected a list of items"),
        ]
        for submitted, status_code, message in cases:
            with self.subTest(submitted=submitted):
                response = self.client.patch(url, {"tags": submitted}, format="json")
                self.assertEqual(status_code, response.status_code, response.content[:1000])
                if message:
                    self.assertIn(message, str(response.data["tags"]))
        persisted = sorted(tag.name for tag in Finding.objects.get(id=finding.id).tags.all())
        self.assertEqual(["tag3", "tag4"], persisted, msg=f"persisted={persisted}")

    # Regression: a deeply nested tag list in string form answered a 500 instead of invalid_json
    def test_finding_patch_tags_deeply_nested_string_is_invalid_json(self):
        finding = Finding.objects.all().first()
        finding.tags = ["tag1"]
        finding.save()
        url = reverse("finding-detail", args=(finding.id,))
        for depth in (10001, 100000):
            with self.subTest(depth=depth):
                response = self.client.patch(url, {"tags": "[" * depth + "]" * depth}, format="json")
                self.assertEqual(400, response.status_code, response.content[:1000])
                self.assertIn("Invalid json list", str(response.data["tags"]))
                persisted = [tag.name for tag in Finding.objects.get(id=finding.id).tags.all()]
                self.assertEqual(["tag1"], persisted, msg=f"persisted={persisted}")

    # Regression: a tag longer than the tag table's name column answered a 500 (DataError) instead of a 400
    def test_patch_tags_longer_than_max_length_is_400(self):
        finding = Finding.objects.all().first()
        finding.tags = ["tag1"]
        finding.save()
        product = Product.objects.all().first()
        product.tags = ["tag1"]
        product.save()
        targets = [
            (reverse("finding-detail", args=(finding.id,)), Finding, finding.id),
            (reverse("product-detail", args=(product.id,)), Product, product.id),
        ]
        cases = [
            ["y" * 300],
            ["y" * 256],
            # split on the comma: one short tag, one too long
            ["ok," + "y" * 256],
            # 200 characters, but 400 once lowercased ("İ".lower() is two code points)
            ["İ" * 200],
        ]
        for url, model, obj_id in targets:
            for tags in cases:
                with self.subTest(url=url, tags=tags[0][:20]):
                    response = self.client.patch(url, {"tags": tags}, format="json")
                    self.assertEqual(400, response.status_code, response.content[:1000])
                    self.assertIn("no more than 255 characters", str(response.data["tags"]))
                    persisted = [tag.name for tag in model.objects.get(id=obj_id).tags.all()]
                    self.assertEqual(["tag1"], persisted, msg=f"persisted={persisted}")

    def test_patch_tags_at_max_length_is_accepted(self):
        finding = Finding.objects.all().first()
        url = reverse("finding-detail", args=(finding.id,))
        tag = "y" * 255
        response = self.client.patch(url, {"tags": [tag]}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        persisted = [tag.name for tag in Finding.objects.get(id=finding.id).tags.all()]
        self.assertEqual([tag], persisted)

    def test_finding_create_tags_with_slashes(self):
        tags = ["a/b/c"]
        finding_id = self.create_finding_with_tags(tags)
        response = self.get_finding_tags_api(finding_id)

        self.assertEqual(len(tags), len(response.get("tags", None)))
        for tag in tags:
            # logger.debug('looking for tag %s in tag list %s', tag, response['tags'])
            self.assertIn(tag, response["tags"])

    def test_import_multipart_tags(self):
        """API-specific test for multipart form data tag handling."""
        with (self.zap_sample5_filename).open(encoding="utf-8") as testfile:
            data = {
                "engagement": [1],
                "file": [testfile],
                "scan_type": ["ZAP Scan"],
                "tags": ["bug,security", "urgent"],  # Attempting to mimic the two "tag" fields (-F 'tags=tag1' -F 'tags=tag2')
            }
            response = self.import_scan(data, 201)
            # Make sure the serializer returns the correct tags
            success_tags = ["bug", "security", "urgent"]
            self.assertEqual(response["tags"], success_tags)
            # Check that the test has the same issue
            test_id = response["test"]
            response = self.get_test_api(test_id)
            self.assertEqual(len(success_tags), len(response.get("tags")))
            for tag in success_tags:
                self.assertIn(tag, response["tags"])


class TagImportMixin:

    """Mixin containing import/reimport tag tests that can be run via API or UI."""

    def setUp(self):
        self.zap_sample5_filename = get_unit_tests_scans_path("zap") / "5_zap_sample_one.xml"
        self.generic_sample_with_tags_filename = get_unit_tests_scans_path("generic") / "generic_report1.json"
        self.generic_sample_with_more_tags_filename = get_unit_tests_scans_path("generic") / "generic_report1_more_tags.json"
        self.trivy_filename = get_unit_tests_scans_path("trivy") / "scheme_2_many_vulns.json"

    def test_import_and_reimport_with_tags(self):
        """Test that tags passed as import parameter are applied to the test."""
        tags = ["tag1", "tag2"]
        import0 = self.import_scan_with_params(self.zap_sample5_filename, tags=tags)
        test_id = import0["test"]

        response = self.get_test_api(test_id)

        self.assertEqual(len(tags), len(response.get("tags")))
        for tag in tags:
            self.assertIn(tag, response["tags"])

        # reimport, do not specify tags: should retain tags
        self.reimport_scan_with_params(test_id, self.zap_sample5_filename)
        self.assertEqual(len(tags), len(response.get("tags")))
        for tag in tags:
            self.assertIn(tag, response["tags"])

        # reimport, specify tags others: currently reimport doesn't do anything with tags param and silently ignores them
        self.reimport_scan_with_params(test_id, self.zap_sample5_filename, tags=["tag3", "tag4"])
        self.assertEqual(len(tags), len(response.get("tags")))
        for tag in tags:
            self.assertIn(tag, response["tags"])

    def test_manually_set_tags_preserved_on_reimport(self):
        """
        Manually set tags on findings must survive a reimport.

        Regression test for finding_post_processing() using tags.set() instead of
        tags.add(), which caused manually-set tags to be silently wiped when reimporting
        with parsers that populate unsaved_tags (Trivy, SARIF, SonarQube, etc.).
        """
        # 1. Import a Trivy scan
        import0 = self.import_scan_with_params(
            self.trivy_filename,
            scan_type="Trivy Scan",
            minimum_severity="Info",
        )
        test_id = import0["test"]

        # 2. Fetch findings and manually tag each one with "bla_bla"
        findings_before = self.get_test_findings_api(test_id)["results"]
        self.assertGreater(len(findings_before), 0, "Expected findings from Trivy scan")
        for finding in findings_before:
            self.patch_finding_api(finding["id"], {"tags": ["bla_bla"]})

        # 3. Confirm the tag was applied before reimport
        findings_before = self.get_test_findings_api(test_id)["results"]
        for finding in findings_before:
            self.assertIn(
                "bla_bla",
                finding["tags"],
                f"Tag 'bla_bla' was not set on finding {finding['id']} before reimport",
            )

        # 4. Reimport the same scan
        self.reimport_scan_with_params(
            test_id,
            self.trivy_filename,
            scan_type="Trivy Scan",
            minimum_severity="Info",
        )

        # 5. Confirm manually set tags survived — reimport must not overwrite them
        findings_after = self.get_test_findings_api(test_id)["results"]
        for finding in findings_after:
            self.assertIn(
                "bla_bla",
                finding["tags"],
                f"Manually set tag 'bla_bla' was overwritten on finding {finding['id']} during reimport",
            )

    def test_import_report_with_tags(self):
        """Test that parser-generated tags on findings are preserved during import/reimport."""
        def assert_tags_in_findings(findings: list[dict], expected_finding_count: int, desired_tags: list[str]) -> None:
            self.assertEqual(expected_finding_count, len(findings))
            for finding in findings:
                self.assertEqual(len(desired_tags), len(finding.get("tags")))
                for tag in desired_tags:
                    self.assertIn(tag, finding["tags"])

        # Import a report with findings that have tags
        import0 = self.import_scan_with_params(self.generic_sample_with_tags_filename, scan_type="Generic Findings Import")
        test_id = import0["test"]
        response = self.get_test_findings_api(test_id)
        findings = response["results"]
        # Make sure we have what we are looking for
        assert_tags_in_findings(findings, 2, ["security", "network"])
        # Reimport with a different report that has more tags — matched findings should retain their original tags
        self.reimport_scan_with_params(test_id, self.generic_sample_with_more_tags_filename, scan_type="Generic Findings Import")
        response = self.get_test_findings_api(test_id)
        findings = response["results"]
        # Tags from the report are not applied to matched findings on reimport, consistent with other fields
        assert_tags_in_findings(findings, 2, ["security", "network"])


@versioned_fixtures
class TagImportTestAPI(DojoAPITestCase, TagImportMixin):

    """Test tag handling during import/reimport via API."""

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        settings.SECURE_SSL_REDIRECT = False
        testuser = User.objects.get(username="admin")
        testuser.usercontactinfo.block_execution = True
        testuser.usercontactinfo.save()
        self.login_as_admin()
        TagImportMixin.setUp(self)


@versioned_fixtures
class TagImportTestUI(DojoAPITestCase, TagImportMixin):

    """Test tag handling during import/reimport via UI."""

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        settings.SECURE_SSL_REDIRECT = False
        testuser = User.objects.get(username="admin")
        testuser.usercontactinfo.block_execution = True
        testuser.usercontactinfo.save()
        self.login_as_admin()
        self.client_ui = Client()
        self.client_ui.force_login(self.get_test_admin())
        TagImportMixin.setUp(self)

    def import_scan_with_params(self, filename, scan_type="ZAP Scan", engagement=1, minimum_severity="Low", *,
                                active=True, verified=False, tags=None, close_old_findings=False, **kwargs):
        """Override to use UI import instead of API."""
        with Path(filename).open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": minimum_severity,
                "active": "force_to_true" if active else "force_to_false",
                "verified": "force_to_true" if verified else "force_to_false",
                "scan_type": scan_type,
                "file": testfile,
                "environment": 1,
                "close_old_findings": close_old_findings,
            }
            if tags is not None:
                # Tagulous form field expects comma-separated string
                payload["tags"] = ",".join(tags) if isinstance(tags, list) else tags

            response = self.client_ui.post(reverse("import_scan_results", args=(engagement,)), payload)
            self.assertEqual(302, response.status_code, response.content[:1000])
            test_id = int(response.url.split("/")[-1])
            return {"test": test_id}

    def reimport_scan_with_params(self, test_id, filename, scan_type="ZAP Scan", minimum_severity="Low", *,
                                  active=True, verified=False, tags=None, close_old_findings=True, **kwargs):
        """Override to use UI reimport instead of API."""
        with Path(filename).open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": minimum_severity,
                "active": "force_to_true" if active else "force_to_false",
                "verified": "force_to_true" if verified else "force_to_false",
                "scan_type": scan_type,
                "file": testfile,
                "close_old_findings": close_old_findings,
            }
            if tags is not None:
                # Tagulous form field expects comma-separated string
                payload["tags"] = ",".join(tags) if isinstance(tags, list) else tags

            response = self.client_ui.post(reverse("re_import_scan_results", args=(test_id,)), payload)
            self.assertEqual(302, response.status_code, response.content[:1000])
            new_test_id = int(response.url.split("/")[-1])
            return {"test": new_test_id}
