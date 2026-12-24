"""Verify the Finding list endpoint query count, ordering, and sort stability."""
from crum import impersonate
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils.timezone import now
from rest_framework.generics import GenericAPIView
from rest_framework.request import Request
from rest_framework.test import APIRequestFactory, APITestCase, force_authenticate

from dojo.finding.api.views import FindingViewSet
from dojo.models import (
    Development_Environment,
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
)


class TestFindingListQueryCount(APITestCase):

    """Query count for /api/v2/findings/ must not grow with the number of findings."""

    PAGE_SIZE = 25

    @classmethod
    def setUpTestData(cls):
        cls.user = Dojo_User.objects.create(
            username="qc_user", is_staff=True, is_superuser=True,
        )
        cls.prod_type = Product_Type.objects.create(name="QC PT")
        cls.test_type = Test_Type.objects.create(name="QC TT")
        cls.env = Development_Environment.objects.create(name="QC Env")
        cls.product = Product.objects.create(
            name="QC Product", description="test", prod_type=cls.prod_type,
        )
        cls.eng = Engagement.objects.create(
            name="QC Eng", description="test", product=cls.product,
            target_start=now(), target_end=now(),
        )
        cls.test_obj = Test.objects.create(
            title="QC Test", description="test", engagement=cls.eng,
            test_type=cls.test_type, environment=cls.env,
            target_start=now(), target_end=now(),
        )

    def setUp(self):
        self.client.force_authenticate(user=self.user)

    def _create_findings(self, count, prefix):
        """Create findings sharing the same test so prefetch counts stay constant."""
        for i in range(count):
            Finding.objects.create(
                title=f"{prefix} Finding {i}", test=self.test_obj,
                reporter=self.user, severity="High",
                description="test", active=True, date=now().date(),
            )

    def _get_page(self, viewset=FindingViewSet, **params):
        request = APIRequestFactory().get("/api/v2/findings/", {"limit": self.PAGE_SIZE, **params})
        force_authenticate(request, user=self.user)
        with impersonate(self.user), CaptureQueriesContext(connection) as queries:
            response = viewset.as_view({"get": "list"})(request)
        self.assertEqual(response.status_code, 200)
        return response.data["results"], len(queries)

    def test_default_page_uses_fewer_queries_than_full_row_pagination(self):
        class FullRowViewSet(FindingViewSet):
            def _paginate_findings(self, queryset):
                # The pre-optimization paginator, with the same vulnerability prefetch.
                return GenericAPIView.paginate_queryset(self, queryset)

        self._create_findings(self.PAGE_SIZE, "baseline")
        self._get_page()  # Warm up one-time lookups before comparing the two paths.
        expected, baseline = self._get_page(FullRowViewSet)
        actual, optimized = self._get_page()
        self.assertEqual(len(actual), self.PAGE_SIZE)
        self.assertEqual(actual, expected)
        self.assertLess(optimized, baseline)

    def test_query_count_stable_as_data_grows(self):
        self._create_findings(self.PAGE_SIZE + 5, "batch1")
        self._get_page()
        _, before = self._get_page()
        self._create_findings(self.PAGE_SIZE + 5, "batch2")
        _, after = self._get_page()
        self.assertEqual(after, before)

    def test_subclass_receives_hydrated_page_in_response_order(self):
        self._create_findings(4, "page")
        captured = []

        class BatchViewSet(FindingViewSet):
            def paginate_queryset(self, queryset):
                page = super().paginate_queryset(queryset)
                captured.extend(page)
                return page

        rows, _ = self._get_page(BatchViewSet, limit=2, offset=1, o="-id")
        self.assertEqual(len(captured), 2)
        for finding in captured:
            self.assertIsInstance(finding, Finding)
        self.assertEqual([finding.pk for finding in captured], [row["id"] for row in rows])
        with self.assertNumQueries(0):
            for finding in captured:
                list(finding.vulnerability_references.all())

    def test_empty_page(self):
        self._create_findings(1, "empty")
        response = self.client.get("/api/v2/findings/", {"offset": 1})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["count"], 1)
        self.assertEqual(response.data["results"], [])

    def test_ordering_by_related_fields(self):
        self._create_findings(3, "related")
        for ordering in ("found_by", "reviewers", "-test__engagement__product__name"):
            with self.subTest(ordering=ordering):
                rows, _ = self._get_page(o=ordering)
                self.assertEqual(len(rows), 3)

    def test_ordering_consistent_across_pages(self):
        self._create_findings(self.PAGE_SIZE * 2 + 5, "stable")
        first, _ = self._get_page()
        second, _ = self._get_page(offset=self.PAGE_SIZE)
        repeat, _ = self._get_page()
        self.assertEqual(len(first), self.PAGE_SIZE)
        self.assertEqual(len(second), self.PAGE_SIZE)
        self.assertEqual(first, repeat)
        self.assertTrue({row["id"] for row in first}.isdisjoint(row["id"] for row in second))

    def test_tag_filter_with_nonunique_ordering_no_duplicates(self):
        self._create_findings(18, "tagged")
        findings = list(Finding.objects.filter(test=self.test_obj).order_by("pk"))
        for index, finding in enumerate(findings):
            finding.tags.set(["t1" if index % 2 == 0 else "t2"])

        ids = []
        for offset in (0, 7, 14):
            rows, _ = self._get_page(tags="t1,t2", o="numerical_severity", limit=7, offset=offset)
            ids.extend(row["id"] for row in rows)
        self.assertEqual(ids, [finding.pk for finding in findings])

    def test_prefetch_test_query_count_stable(self):
        self._create_findings(self.PAGE_SIZE, "shared")
        self._get_page(prefetch="test")
        small, small_count = self._get_page(limit=2, prefetch="test")
        large, large_count = self._get_page(prefetch="test")
        self.assertEqual(len(small), 2)
        self.assertEqual(len(large), self.PAGE_SIZE)
        self.assertEqual(large_count, small_count)

    def test_subclass_can_opt_out_of_id_first_pagination(self):
        self._create_findings(3, "optout")
        calls = []

        class OptOutViewSet(FindingViewSet):
            id_first_list_pagination = False

            def _paginate_findings(self, queryset):
                calls.append(queryset)
                return super()._paginate_findings(queryset)

        rows, _ = self._get_page(OptOutViewSet, o="id")
        self.assertEqual(calls, [])
        self.assertEqual(
            [row["id"] for row in rows],
            list(Finding.objects.filter(test=self.test_obj).order_by("id").values_list("id", flat=True)),
        )

    def test_id_first_page_hydrates_from_only_queryset(self):
        self._create_findings(3, "only")
        viewset = FindingViewSet()
        viewset.action = "list"
        viewset.format_kwarg = None
        viewset.request = Request(APIRequestFactory().get("/api/v2/findings/", {"limit": 2}))
        queryset = Finding.objects.filter(test=self.test_obj).order_by("-id").only("id", "title")

        # select_related on a relation left out of .only() would raise FieldError here.
        page = viewset._paginate_findings(queryset)

        expected = list(queryset.values_list("id", flat=True)[:2])
        self.assertEqual([finding.pk for finding in page], expected)
        for finding in page:
            self.assertEqual(finding.get_deferred_fields() & {"id", "title"}, set())
            # The .only() restriction survives hydration (test_id is not checked: hydration
            # attaches the shared Test instance, which sets it).
            self.assertIn("description", finding.get_deferred_fields())
